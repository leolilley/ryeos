//! Unified bundle binary resolution for runtimes + handlers.
//!
//! Accepts two intentional cross-consumer ref shapes — neither is a
//! compatibility shim; they're the canonical forms used by different
//! authoring surfaces and the resolver normalizes both to the same
//! verified `<bundle>/.ryeos/bin/<host_triple>/<name>` path:
//!
//!   - `bin:<name>` — the canonical short form used by tool YAMLs.
//!     The triple is implicit (always the host triple), so authors
//!     don't have to mention it; it's also the form `ryeos publish`
//!     emits when describing tool binary refs.
//!
//!   - `bin/<triple>/<name>` — the path-style form used by runtime
//!     YAMLs and handler descriptors. The triple is explicit so a
//!     bundle can ship multiple architectures side-by-side and the
//!     descriptor unambiguously names which one it covers.
//!
//!   - `bin/{triple}/<name>` — the literal-placeholder variant of the
//!     path-style form. Authors who want the explicit `bin/<triple>/<name>`
//!     shape (so a descriptor visibly declares it's pointing at an
//!     architecture-namespaced binary) but don't want to hard-code one
//!     architecture write `{triple}` and the resolver substitutes the
//!     host triple before the normal explicit-path verification runs.
//!
//! All three shapes go through the same manifest-hash + trust-store
//! verification path below.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use lillux::crypto::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::contracts::{ItemSourceRoot, ItemSpace};
use crate::error::EngineError;
use crate::executor_resolution::SignerSource;
use crate::item_resolution::ResolutionRoots;
use crate::resolution::TrustClass;
use crate::trust::TrustStore;

/// Result of resolving a binary reference.
#[derive(Debug)]
pub struct ResolvedBinary {
    pub absolute_path: PathBuf,
    /// Raw SHA-256 of the exact verified executable bytes.
    pub content_hash: String,
    pub manifest_hash: String,
    pub item_source_hash: String,
    pub signer_fingerprint: String,
    pub target_triple: String,
}

#[derive(Debug)]
pub struct CapturedExecutable {
    pub identity: ResolvedBinary,
    /// Exact signed executor source, retained alongside the admitted native
    /// bytes so a later cleanup-only generation can be verified historically.
    pub source_proof: BundlePayloadSourceProof,
    pub handle: lillux::InheritedDescriptorAuthority,
}

/// Actual signed executable capture under the TrustStore supplied to the
/// capture operation. Private fields preserve the successful verification and
/// same sealed descriptor; caller-authored capture metadata cannot create it.
///
/// These are content-verification facts only. This does not establish node
/// admission, a registered generation, native execution or settlement. A
/// protected consumer must independently bind its actual node trust, selected
/// backend and the same descriptor to its original held/running launch.
#[derive(Debug)]
pub struct VerifiedCapturedExecutable {
    captured: CapturedExecutable,
}

impl VerifiedCapturedExecutable {
    /// Borrow the actual retained capture without transferring or replacing
    /// its descriptor or source facts. The ordinary metadata remains metadata;
    /// this borrow grants no node, process, driver or financial authority.
    pub fn captured(&self) -> &CapturedExecutable {
        &self.captured
    }
}

/// Signed bundle bytes selected for a guest target. The captured descriptor is
/// sealed as non-executable data; selecting a guest payload never makes it a
/// locally dispatchable command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePayloadIdentity {
    pub content_hash: String,
    pub manifest_hash: String,
    pub item_source_hash: String,
    pub signer_fingerprint: String,
    pub target_triple: String,
}

#[derive(Debug)]
pub struct CapturedBundlePayload {
    pub identity: BundlePayloadIdentity,
    pub source_proof: BundlePayloadSourceProof,
    handle: lillux::InheritedDescriptorAuthority,
    pub bytes: u64,
}

/// Exact already-verified source documents for one selected guest payload.
/// The canonical objects are retained as values here so their CAS byte form
/// can be produced by the durable publisher without reopening installed paths.
#[derive(Debug)]
pub struct BundlePayloadSourceProof {
    pub selected_item_ref: String,
    pub signed_manifest_ref: Vec<u8>,
    pub manifest_object: serde_json::Value,
    pub item_source_object: serde_json::Value,
    pub signed_sidecar: Vec<u8>,
}

/// Verify an exact historically signed executor selection without consulting
/// the current installed Bundle or granting that old signer fresh authority.
/// The caller must separately hash/size-check the retained payload CAS blob
/// and prove this proof belongs to the signed Bundle declaration it uses.
pub fn verify_retained_bundle_payload_proof(
    proof: &BundlePayloadSourceProof,
    identity: &BundlePayloadIdentity,
    expected_mode: u32,
    verifier: &VerifyingKey,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        lillux::crypto::fingerprint(verifier) == identity.signer_fingerprint,
        "retained executor verifier differs from signed source identity"
    );
    anyhow::ensure!(
        proof
            .selected_item_ref
            .starts_with(&format!("bin/{}/", identity.target_triple))
            && proof.signed_manifest_ref.len() as u64
                <= crate::executor_resolution::MAX_EXECUTOR_MANIFEST_REF_BYTES
            && proof.signed_sidecar.len() <= MAX_EXECUTOR_ITEM_SOURCE_SIDECAR_BYTES,
        "retained executor proof target or byte bound differs"
    );
    let signed_ref = std::str::from_utf8(&proof.signed_manifest_ref)?;
    let verified_ref = crate::executor_resolution::verify_signed_executor_manifest_ref(
        signed_ref,
        |fingerprint| (fingerprint == identity.signer_fingerprint).then_some(*verifier),
        TrustClass::TrustedBundle,
    )?;
    anyhow::ensure!(
        verified_ref.signer_fingerprint == identity.signer_fingerprint
            && verified_ref.manifest_hash == identity.manifest_hash,
        "retained signed executor ref differs from manifest identity"
    );
    let manifest_bytes = lillux::canonical_json_bounded(
        &proof.manifest_object,
        usize::try_from(MAX_EXECUTOR_MANIFEST_OBJECT_BYTES)?,
    )?;
    anyhow::ensure!(
        manifest_bytes.len() as u64 <= MAX_EXECUTOR_MANIFEST_OBJECT_BYTES
            && lillux::sha256_hex(&manifest_bytes) == identity.manifest_hash,
        "retained executor manifest object differs from signed ref"
    );
    let manifest = crate::executor_resolution::verify_executor_manifest_object(
        &proof.manifest_object,
        &identity.manifest_hash,
    )?;
    anyhow::ensure!(
        manifest.get(&proof.selected_item_ref) == Some(&identity.item_source_hash),
        "retained executor manifest does not select ItemSource"
    );
    let item_bytes = lillux::canonical_json_bounded(
        &proof.item_source_object,
        usize::try_from(MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES)?,
    )?;
    anyhow::ensure!(
        item_bytes.len() as u64 <= MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES
            && lillux::sha256_hex(&item_bytes) == identity.item_source_hash,
        "retained executor ItemSource differs from selected object"
    );
    let (content_hash, mode) = crate::executor_resolution::verify_executor_item_source(
        &proof.item_source_object,
        &identity.item_source_hash,
        &proof.selected_item_ref,
    )?;
    anyhow::ensure!(
        content_hash == identity.content_hash && mode == expected_mode,
        "retained executor ItemSource differs from executable payload contract"
    );
    let bin_name = proof
        .selected_item_ref
        .rsplit('/')
        .next()
        .ok_or_else(|| anyhow::anyhow!("retained executor ref has no binary name"))?;
    let sidecar_signer = verify_item_source_sidecar_bytes(
        bin_name,
        Path::new("retained executor CAS"),
        &proof.selected_item_ref,
        &proof.item_source_object,
        &proof.signed_sidecar,
        SignerSource::Key(&|fingerprint| {
            (fingerprint == identity.signer_fingerprint).then_some(*verifier)
        }),
    )?;
    anyhow::ensure!(
        sidecar_signer == identity.signer_fingerprint,
        "retained executor sidecar signer differs from Bundle"
    );
    Ok(())
}

/// Refuse a retained signed text whose signer is revoked now, for an act
/// that retained evidence is about to drive. Reading the evidence to report
/// needs no such check, and a signer that is only retired still stands. Each
/// entry is one signed text (a manifest ref, a sidecar) whose first line is
/// its `#` signature header; a text with no parseable header is left to the
/// verification that owns malformed evidence.
pub fn refuse_retained_signers_revoked(
    signed_texts: &[&[u8]],
    trust_store: &TrustStore,
) -> Result<(), crate::trust::RetainedSignerRevoked> {
    for bytes in signed_texts {
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        let Some((line, _)) = text.split_once('\n') else {
            continue;
        };
        let Some(header) = lillux::signature::parse_signature_line(line, "#", None) else {
            continue;
        };
        trust_store
            .refuse_retained_signer_revoked(&header.signer_fingerprint, &header.content_hash)?;
    }
    Ok(())
}

/// [`refuse_retained_signers_revoked`] over one retained executor proof's
/// signed manifest ref and ItemSource sidecar.
pub fn refuse_retained_payload_signer_revoked(
    proof: &BundlePayloadSourceProof,
    trust_store: &TrustStore,
) -> Result<(), crate::trust::RetainedSignerRevoked> {
    refuse_retained_signers_revoked(
        &[&proof.signed_manifest_ref, &proof.signed_sidecar],
        trust_store,
    )
}

/// [`refuse_retained_payload_signer_revoked`] for a retained Bundle member
/// source proof.
pub fn refuse_retained_member_signer_revoked(
    proof: &ryeos_state::objects::BundleExecutorMemberSourceProofV1,
    trust_store: &TrustStore,
) -> Result<(), crate::trust::RetainedSignerRevoked> {
    refuse_retained_signers_revoked(
        &[
            &proof.signed_executor_manifest_ref,
            &proof.signed_item_source_sidecar,
        ],
        trust_store,
    )
}

/// Revalidate the retained Bundle member-source signatures at a rooted direct
/// recovery consumer. This verifies the executor-manifest ref and ItemSource
/// sidecar against the current authorized key; it does not authenticate the
/// separately retained Bundle-selection identity.
pub fn verify_retained_bundle_executor_member_proof(
    proof: &ryeos_state::objects::BundleExecutorMemberSourceProofV1,
    manifest_hash: &str,
    signer_fingerprint: &str,
    content_hash: &str,
    verifier: &VerifyingKey,
) -> anyhow::Result<()> {
    proof.validate(manifest_hash, signer_fingerprint, content_hash)?;
    let identity = BundlePayloadIdentity {
        content_hash: content_hash.to_owned(),
        manifest_hash: manifest_hash.to_owned(),
        item_source_hash: proof.item_source_hash.clone(),
        signer_fingerprint: signer_fingerprint.to_owned(),
        target_triple: proof.target_triple.clone(),
    };
    let source = BundlePayloadSourceProof {
        selected_item_ref: proof.selected_item_ref.clone(),
        signed_manifest_ref: proof.signed_executor_manifest_ref.clone(),
        manifest_object: proof.executor_manifest_object.clone(),
        item_source_object: proof.item_source_object.clone(),
        signed_sidecar: proof.signed_item_source_sidecar.clone(),
    };
    verify_retained_bundle_payload_proof(&source, &identity, proof.expected_mode, verifier)
}

struct VerifiedBundleBinary {
    identity: ResolvedBinary,
    source_proof: BundlePayloadSourceProof,
    expected_mode: u32,
}

const MAX_EXECUTOR_MANIFEST_OBJECT_BYTES: u64 = 1024 * 1024;
const MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES: u64 = 64 * 1024;
const MAX_EXECUTOR_ITEM_SOURCE_SIDECAR_BYTES: usize = 1024 * 1024;

fn load_executor_cas_object_bounded(
    cas: &lillux::CasStore,
    hash: &str,
    maximum_bytes: u64,
) -> anyhow::Result<Option<serde_json::Value>> {
    cas.get_object_bounded(hash, maximum_bytes)
}

impl CapturedBundlePayload {
    pub fn authority(&self) -> &lillux::InheritedDescriptorAuthority {
        &self.handle
    }
}

/// Signed identity of one bundle's complete native-executor authorization
/// manifest. A published declarative bundle has an identity for its signed
/// empty executor set even though it has no `.ryeos/bin` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleExecutorManifestIdentity {
    pub manifest_hash: String,
    pub signer_fingerprint: String,
}

struct VerifiedBundleExecutorSet {
    identity: Option<BundleExecutorManifestIdentity>,
    /// Signed executor item ref to the hash of its ItemSource object, which
    /// commits the content blob hash, mode and item ref.
    item_sources: HashMap<String, String>,
    /// Signed executor item ref to the verified content hash of its
    /// installed executable bytes.
    content_hashes: std::collections::BTreeMap<String, String>,
}

/// Capture exact signed executable bytes and retain a private witness of this
/// actual successful capture operation under the supplied trust store.
///
/// An arbitrary supplied store cannot confer node admission. Only a separately
/// guarded consumer can associate these facts with its independently admitted
/// node generation/backend and the same actual selected launch. This function
/// accepts no caller-built CapturedExecutable or provenance DTO.
pub fn capture_verified_bundle_binary_ref(
    binary_ref: &str,
    bundle_root: &Path,
    node_trust_store: &TrustStore,
) -> Result<VerifiedCapturedExecutable, EngineError> {
    let captured = capture_bundle_binary_ref(binary_ref, bundle_root, node_trust_store)?;
    Ok(VerifiedCapturedExecutable { captured })
}

/// Resolve, verify, open without following symlinks, and re-hash an installed
/// bundle executable. The verified bytes are copied into a sealed anonymous
/// file so later mutation of the installed path cannot change what executes.
pub fn capture_bundle_binary_ref(
    binary_ref: &str,
    bundle_root: &Path,
    node_trust_store: &TrustStore,
) -> Result<CapturedExecutable, EngineError> {
    let verified = resolve_bundle_binary_ref_for_target(
        binary_ref,
        env!("RYEOS_ENGINE_HOST_TRIPLE"),
        bundle_root,
        SignerSource::TrustStore(node_trust_store),
        TrustClass::TrustedBundle,
        None,
    )?;
    let VerifiedBundleBinary {
        identity,
        source_proof,
        expected_mode: _,
    } = verified;

    #[cfg(unix)]
    let handle = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&identity.absolute_path)
    };
    #[cfg(not(unix))]
    let handle = std::fs::OpenOptions::new()
        .read(true)
        .open(&identity.absolute_path);
    let mut handle = handle.map_err(|error| {
        EngineError::Internal(format!(
            "capture verified executable {}: {error}",
            identity.absolute_path.display()
        ))
    })?;
    validate_captured_executable(&handle, &identity.absolute_path)?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut handle, &mut bytes).map_err(|error| {
        EngineError::Internal(format!(
            "read captured executable {}: {error}",
            identity.absolute_path.display()
        ))
    })?;
    let observed = lillux::sha256_hex(&bytes);
    if observed != identity.content_hash {
        return Err(EngineError::BinHashMismatch {
            bin: binary_ref.to_string(),
            declared: identity.content_hash,
            computed: observed,
        });
    }
    let handle =
        lillux::sealed_executable_memfd(c"ryeos-bundle-executable", &bytes).map_err(|error| {
            EngineError::Internal(format!(
                "materialize immutable executable {}: {error}",
                identity.absolute_path.display()
            ))
        })?;
    Ok(CapturedExecutable {
        identity,
        source_proof,
        handle,
    })
}

/// Capture one signed executable *as data* for an explicitly selected guest
/// target. The bound includes the sealed copy and prevents an installed bundle
/// from forcing an unbounded daemon allocation during preparation.
pub fn capture_bundle_payload_for_target(
    binary_ref: &str,
    target_triple: &str,
    bundle_root: &Path,
    node_trust_store: &TrustStore,
    maximum_bytes: u64,
) -> Result<CapturedBundlePayload, EngineError> {
    if maximum_bytes == 0 || maximum_bytes > 64 * 1024 * 1024 {
        return Err(EngineError::Internal(
            "guest bundle payload bound is outside the supported range".into(),
        ));
    }
    let verified = resolve_bundle_binary_ref_for_target(
        binary_ref,
        target_triple,
        bundle_root,
        SignerSource::TrustStore(node_trust_store),
        TrustClass::TrustedBundle,
        Some(maximum_bytes),
    )?;
    let identity = verified.identity;
    let bin_dir = identity.absolute_path.parent().ok_or_else(|| {
        EngineError::Internal("verified guest payload has no parent directory".into())
    })?;
    let name = identity
        .absolute_path
        .file_name()
        .ok_or_else(|| EngineError::Internal("verified guest payload has no file name".into()))?;
    let parent = lillux::PinnedDirectory::open(bin_dir)
        .map_err(|error| EngineError::Internal(format!("pin guest payload directory: {error:#}")))?
        .ok_or_else(|| EngineError::BinNotFound {
            bin: binary_ref.to_owned(),
            searched: bin_dir.display().to_string(),
        })?;
    let file = parent
        .open_pinned_regular(name, false)
        .map_err(|error| EngineError::Internal(format!("pin guest payload: {error:#}")))?
        .ok_or_else(|| EngineError::BinNotFound {
            bin: binary_ref.to_owned(),
            searched: identity.absolute_path.display().to_string(),
        })?;
    let observation = file
        .observation()
        .map_err(|error| EngineError::Internal(format!("observe guest payload: {error:#}")))?;
    let bytes = file
        .read_stable_bounded(&observation, maximum_bytes)
        .map_err(|error| EngineError::Internal(format!("read guest payload: {error:#}")))?;
    let observed = lillux::sha256_hex(&bytes);
    if observed != identity.content_hash {
        return Err(EngineError::BinHashMismatch {
            bin: binary_ref.to_owned(),
            declared: identity.content_hash,
            computed: observed,
        });
    }
    let handle = lillux::sealed_memfd(c"ryeos-bundle-guest-payload", &bytes)
        .map_err(|error| EngineError::Internal(format!("seal guest payload: {error}")))?;
    Ok(CapturedBundlePayload {
        identity: BundlePayloadIdentity {
            content_hash: identity.content_hash,
            manifest_hash: identity.manifest_hash,
            item_source_hash: identity.item_source_hash,
            signer_fingerprint: identity.signer_fingerprint,
            target_triple: identity.target_triple,
        },
        source_proof: verified.source_proof,
        handle,
        bytes: bytes.len() as u64,
    })
}

#[cfg(target_os = "linux")]
fn validate_captured_executable(handle: &std::fs::File, path: &Path) -> Result<(), EngineError> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::PermissionsExt as _;

    let metadata = handle.metadata().map_err(|error| {
        EngineError::Internal(format!("inspect executable {}: {error}", path.display()))
    })?;
    if !metadata.file_type().is_file() {
        return Err(EngineError::Internal(format!(
            "refuse executable {}: captured object is not a regular file",
            path.display()
        )));
    }
    let mode = metadata.permissions().mode();
    if mode & 0o111 == 0 {
        return Err(EngineError::Internal(format!(
            "refuse executable {}: no execute bit is set",
            path.display()
        )));
    }
    if mode & (libc::S_ISUID | libc::S_ISGID) != 0 {
        return Err(EngineError::Internal(format!(
            "refuse executable {}: setuid and setgid files are forbidden",
            path.display()
        )));
    }

    // An exact byte digest does not cover Linux file capabilities. Refuse the
    // xattr before copying the verified bytes into the unprivileged memfd.
    let result = unsafe {
        libc::fgetxattr(
            handle.as_raw_fd(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if result >= 0 {
        return Err(EngineError::Internal(format!(
            "refuse executable {}: Linux file capabilities are forbidden",
            path.display()
        )));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() != Some(libc::ENODATA) {
        return Err(EngineError::Internal(format!(
            "inspect Linux file capabilities on {}: {error}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn validate_captured_executable(_handle: &std::fs::File, path: &Path) -> Result<(), EngineError> {
    Err(EngineError::Internal(format!(
        "immutable executable capture is unsupported on this platform: {}",
        path.display()
    )))
}

/// Resolve a runtime command binary ref for a concrete wrapper item.
///
/// Accepted shapes:
///   - `bin:<name>` — existing behavior, resolved in the wrapper item's bundle.
///   - `bin:<bundle>/<name>` — qualified behavior, resolved in the registered
///     signed bundle whose manifest name is `<bundle>`.
///
/// Qualified refs intentionally change only executable materialization. Runtime
/// callback authority remains attached to the wrapper item that requested the
/// subprocess, not to the bundle that ships the binary.
pub fn resolve_runtime_binary_command_ref(
    binary_ref: &str,
    wrapper_source_root: &crate::contracts::ItemSourceRoot,
    wrapper_source_space: ItemSpace,
    wrapper_source_path: &Path,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
    root_trust_class: TrustClass,
) -> Result<ResolvedBinary, EngineError> {
    resolve_runtime_binary_command_ref_verified(
        binary_ref,
        wrapper_source_root,
        wrapper_source_space,
        wrapper_source_path,
        roots,
        trust_store,
        root_trust_class,
    )
    .map(|(verified, _, _)| verified.identity)
}

/// Resolve a runtime command and retain the exact authenticated source
/// documents and request origin for the mandatory admitted BundleExecutor
/// proof. The selection is copied from the authenticated runtime-definition
/// owner supplied by plan construction.
pub fn resolve_runtime_binary_command_ref_with_selection(
    binary_ref: &str,
    wrapper_source_root: &crate::contracts::ItemSourceRoot,
    wrapper_source_space: ItemSpace,
    wrapper_source_path: &Path,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
    root_trust_class: TrustClass,
    selection: &crate::contracts::PlanRuntimeBinarySelection,
) -> Result<
    (
        ResolvedBinary,
        ryeos_state::objects::BundleExecutorMemberSourceProofV1,
    ),
    EngineError,
> {
    let (verified, origin, selected_bundle) = resolve_runtime_binary_command_ref_verified(
        binary_ref,
        wrapper_source_root,
        wrapper_source_space,
        wrapper_source_path,
        roots,
        trust_store,
        root_trust_class,
    )?;
    let identity = verified.identity;
    let proof = ryeos_state::objects::BundleExecutorMemberSourceProofV1 {
        requested_binary_ref: binary_ref.to_owned(),
        request_origin: origin,
        selected_bundle,
        runtime_selection: ryeos_state::objects::RetainedRuntimeBinarySelectionV1 {
            definition_owner: retained_runtime_definition_owner(&selection.definition_owner),
            definition_owner_chain_index: selection.definition_owner_chain_index,
            authored_command: selection.authored_command.clone(),
            expanded_command: selection.expanded_command.clone(),
        },
        selected_item_ref: verified.source_proof.selected_item_ref,
        target_triple: identity.target_triple.clone(),
        item_source_hash: identity.item_source_hash.clone(),
        expected_mode: verified.expected_mode,
        signed_executor_manifest_ref: verified.source_proof.signed_manifest_ref,
        executor_manifest_object: verified.source_proof.manifest_object,
        item_source_object: verified.source_proof.item_source_object,
        signed_item_source_sidecar: verified.source_proof.signed_sidecar,
    };
    proof
        .validate(
            &identity.manifest_hash,
            &identity.signer_fingerprint,
            &identity.content_hash,
        )
        .map_err(|error| EngineError::BinManifestInvalid {
            bin: binary_ref.to_owned(),
            reason: format!("{error:#}"),
        })?;
    Ok((identity, proof))
}

fn retained_runtime_definition_owner(
    owner: &crate::contracts::PlanTrustAuthority,
) -> ryeos_state::objects::RetainedRuntimeDefinitionOwnerV1 {
    use ryeos_state::objects::{RetainedItemSpaceV1 as Space, RetainedTrustClassV1 as Trust};
    ryeos_state::objects::RetainedRuntimeDefinitionOwnerV1 {
        requested_id: owner.requested_id.clone(),
        canonical_ref: owner.canonical_ref.clone(),
        source_space: match owner.source_space {
            ItemSpace::Project => Space::Project,
            ItemSpace::Bundle => Space::Bundle,
            ItemSpace::Node => Space::Node,
        },
        trust_class: match owner.trust_class {
            TrustClass::TrustedBundle => Trust::TrustedBundle,
            TrustClass::TrustedProject => Trust::TrustedProject,
            TrustClass::TrustedNode => Trust::TrustedNode,
            TrustClass::UntrustedProject => Trust::UntrustedProject,
            TrustClass::Unsigned => Trust::Unsigned,
        },
        signer_fingerprint: owner.signer_fingerprint.clone(),
        content_hash: owner.content_hash.clone(),
        raw_content_digest: owner.raw_content_digest.clone(),
    }
}

fn resolve_runtime_binary_command_ref_verified(
    binary_ref: &str,
    wrapper_source_root: &crate::contracts::ItemSourceRoot,
    wrapper_source_space: ItemSpace,
    wrapper_source_path: &Path,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
    root_trust_class: TrustClass,
) -> Result<
    (
        VerifiedBundleBinary,
        ryeos_state::objects::BundleExecutorRequestOriginV1,
        ryeos_state::objects::SelectedBundleIdentityV1,
    ),
    EngineError,
> {
    let Some(rest) = binary_ref.strip_prefix("bin:") else {
        return Err(EngineError::InvalidBinPrefix {
            raw: binary_ref.to_string(),
            detail: "runtime command binary_ref must start with `bin:`".into(),
        });
    };

    let slash_count = rest.matches('/').count();
    match slash_count {
        0 => {
            let registered = roots
                .authoritative_root(
                    wrapper_source_root,
                    wrapper_source_space,
                    Some(wrapper_source_path),
                )
                .map_err(|error| EngineError::InvalidBinPrefix {
                    raw: binary_ref.to_string(),
                    detail: error.to_string(),
                })?;
            let bundle_root = registered.content_root.as_deref().ok_or_else(|| {
                EngineError::InvalidBinPrefix {
                    raw: binary_ref.to_string(),
                    detail: "wrapper source has no registered content root".to_owned(),
                }
            })?;
            let crate::contracts::ItemSourceRoot::Bundle { name: wrapper_name } = wrapper_source_root else {
                return Err(EngineError::InvalidBinPrefix {
                    raw: binary_ref.to_owned(),
                    detail: "unqualified binary refs require typed wrapper Bundle provenance".to_owned(),
                });
            };
            let wrapper_manifest = crate::plan_builder::verify_bundle_source_manifest_identity(
                bundle_root, wrapper_name, trust_store,
            )?;
            let verified = resolve_bundle_binary_ref_for_target(
                binary_ref,
                env!("RYEOS_ENGINE_HOST_TRIPLE"),
                bundle_root,
                SignerSource::TrustStore(trust_store),
                root_trust_class,
                None,
            )?;
            Ok((
                verified,
                ryeos_state::objects::BundleExecutorRequestOriginV1::WrapperBundle {
                    wrapper_bundle_name: wrapper_name.clone(),
                },
                ryeos_state::objects::SelectedBundleIdentityV1 {
                    name: wrapper_manifest.name,
                    body_digest: wrapper_manifest.body_digest,
                    signer_fingerprint: wrapper_manifest.signer_fingerprint,
                },
            ))
        }
        1 => {
            let (target_bundle, bin_name) = rest.split_once('/').expect("one slash checked above");
            validate_bundle_name(target_bundle, binary_ref)?;
            validate_bin_name(bin_name, binary_ref)?;

            let registered = roots
                .authoritative_root(
                    wrapper_source_root,
                    wrapper_source_space,
                    Some(wrapper_source_path),
                )
                .map_err(|error| EngineError::InvalidBinPrefix {
                    raw: binary_ref.to_string(),
                    detail: error.to_string(),
                })?;
            let crate::contracts::ItemSourceRoot::Bundle { name: source_name } =
                wrapper_source_root
            else {
                return Err(EngineError::InvalidBinPrefix {
                    raw: binary_ref.to_string(),
                    detail: "qualified binary refs require typed bundle provenance".to_owned(),
                });
            };
            let source_root = registered.content_root.as_deref().ok_or_else(|| {
                EngineError::InvalidBinPrefix {
                    raw: binary_ref.to_string(),
                    detail: "wrapper bundle has no registered content root".to_owned(),
                }
            })?;
            let source_manifest = crate::plan_builder::verify_bundle_source_manifest_identity(
                source_root,
                source_name,
                trust_store,
            )?;
            let (target_root, target_manifest) =
                find_qualified_target_bundle(target_bundle, roots, trust_store)?;

            ensure_qualified_binary_dependency(&source_manifest, &target_manifest)?;

            let verified = resolve_bundle_binary_ref_for_target(
                &format!("bin:{bin_name}"),
                env!("RYEOS_ENGINE_HOST_TRIPLE"),
                &target_root,
                SignerSource::TrustStore(trust_store),
                root_trust_class,
                None,
            )?;
            Ok((
                verified,
                ryeos_state::objects::BundleExecutorRequestOriginV1::QualifiedBundleAlias {
                    bundle_alias: target_bundle.to_owned(),
                },
                ryeos_state::objects::SelectedBundleIdentityV1 {
                    name: target_manifest.name,
                    body_digest: target_manifest.body_digest,
                    signer_fingerprint: target_manifest.signer_fingerprint,
                },
            ))
        }
        _ => Err(EngineError::InvalidBinPrefix {
            raw: binary_ref.to_string(),
            detail: "qualified binary refs must be `bin:<bundle>/<binary>`; bundle and binary names cannot contain `/`".into(),
        }),
    }
}

/// Resolve a binary reference relative to a bundle root.
///
/// Accepted shapes:
///   - `bin:<name>` — name resolved against `<bundle>/.ryeos/bin/<host_triple>/`
///   - `bin/<triple>/<name>` — explicit triple path (must equal host triple)
///
/// Verification:
///   - The file must exist at the resolved path.
///   - The bundle's manifest must contain an entry for the binary
///     whose hash matches the on-disk content.
///   - The manifest's signer must be present in the trust store.
///
/// Errors are EngineError variants — InvalidBinPrefix, BinNotFound,
/// BinHashMismatch, BinUntrusted (existing variants from foundation
/// wave).
///
/// The key comes from the caller's closure and no signer standing is judged:
/// for a caller's own key. A node trust store's signers resolve through
/// [`resolve_bundle_binary_ref_trusted`].
pub fn resolve_bundle_binary_ref(
    binary_ref: &str,
    bundle_root: &Path,
    trusted_verifying_key: impl Fn(&str) -> Option<VerifyingKey>,
    root_trust_class: TrustClass,
) -> Result<ResolvedBinary, EngineError> {
    resolve_bundle_binary_ref_for_target(
        binary_ref,
        env!("RYEOS_ENGINE_HOST_TRIPLE"),
        bundle_root,
        SignerSource::Key(&trusted_verifying_key),
        root_trust_class,
        None,
    )
    .map(|verified| verified.identity)
}

/// [`resolve_bundle_binary_ref`] for signers from the node trust store: the
/// manifest ref and the ItemSource sidecar signers are looked up there, and
/// each must stand (not revoked; a retired signer only for content the node
/// held when it retired the key).
pub fn resolve_bundle_binary_ref_trusted(
    binary_ref: &str,
    bundle_root: &Path,
    trust_store: &TrustStore,
    root_trust_class: TrustClass,
) -> Result<ResolvedBinary, EngineError> {
    resolve_bundle_binary_ref_for_target(
        binary_ref,
        env!("RYEOS_ENGINE_HOST_TRIPLE"),
        bundle_root,
        SignerSource::TrustStore(trust_store),
        root_trust_class,
        None,
    )
    .map(|verified| verified.identity)
}

fn resolve_bundle_binary_ref_for_target(
    binary_ref: &str,
    triple: &str,
    bundle_root: &Path,
    signers: SignerSource<'_>,
    root_trust_class: TrustClass,
    maximum_bytes: Option<u64>,
) -> Result<VerifiedBundleBinary, EngineError> {
    if !is_safe_executor_path_segment(triple) {
        return Err(EngineError::InvalidBinPrefix {
            raw: binary_ref.to_owned(),
            detail: "guest target triple is not a safe executor segment".into(),
        });
    }

    // Determine the binary name and item_ref based on ref shape.
    let (bin_name, item_ref, bin_path) = if let Some(name) = binary_ref.strip_prefix("bin:") {
        // Canonical short shape: bin:<name> (triple implicit = host)
        let name = name.trim();
        validate_bin_name(name, binary_ref)?;
        let path = bundle_root
            .join(crate::AI_DIR)
            .join("bin")
            .join(triple)
            .join(name);
        let iref = format!("bin/{triple}/{name}");
        (name.to_string(), iref, path)
    } else if binary_ref.starts_with("bin/") {
        // Path-style shape: bin/<triple>/<name>
        //
        // Authors may write the literal placeholder `{triple}` in the
        // triple segment; we substitute the host triple here so the
        // descriptor stays portable across architectures while still
        // visibly carrying the architecture-namespaced shape.
        let parts: Vec<&str> = binary_ref.splitn(4, '/').collect();
        if parts.len() != 3 {
            return Err(EngineError::InvalidBinPrefix {
                raw: binary_ref.to_string(),
                detail: "path-style binary_ref must be `bin/<triple>/<name>`".into(),
            });
        }
        let raw_ref_triple = parts[1];
        let name = parts[2];

        let ref_triple = if raw_ref_triple == "{triple}" {
            triple
        } else {
            raw_ref_triple
        };

        if ref_triple != triple {
            return Err(EngineError::InvalidBinPrefix {
                raw: binary_ref.to_string(),
                detail: format!(
                    "binary_ref triple `{ref_triple}` doesn't match host triple `{triple}`"
                ),
            });
        }

        validate_bin_name(name, binary_ref)?;

        let path = bundle_root
            .join(crate::AI_DIR)
            .join("bin")
            .join(triple)
            .join(name);
        // Normalize the item_ref used for manifest lookup to the
        // resolved triple so manifests don't have to track placeholders.
        let iref = format!("bin/{triple}/{name}");
        (name.to_string(), iref, path)
    } else {
        return Err(EngineError::InvalidBinPrefix {
            raw: binary_ref.to_string(),
            detail: "binary_ref must start with `bin:` or `bin/<triple>/`".into(),
        });
    };

    // --- Common verification path ---

    let bin_dir = bin_path.parent().ok_or_else(|| EngineError::BinNotFound {
        bin: bin_name.clone(),
        searched: "cannot determine binary directory".into(),
    })?;

    if !bin_dir.is_dir() {
        return Err(EngineError::BinNotFound {
            bin: bin_name.clone(),
            searched: format!("expected triple dir {}", bin_dir.display()),
        });
    }

    if !bin_path.exists() {
        return Err(EngineError::BinNotFound {
            bin: bin_name.clone(),
            searched: bin_path.display().to_string(),
        });
    }

    // --- Confinement: resolved path must be under the canonical bin dir ---

    let canonical_bin_dir = bin_dir.canonicalize().map_err(|e| {
        EngineError::Internal(format!(
            "failed to canonicalize bin dir {}: {e}",
            bin_dir.display()
        ))
    })?;
    let canonical_resolved = bin_path.canonicalize().map_err(|e| {
        EngineError::Internal(format!(
            "failed to canonicalize resolved path {}: {e}",
            bin_path.display()
        ))
    })?;

    // Verify the canonical resolved path starts with the canonical bin dir.
    if !canonical_resolved.starts_with(&canonical_bin_dir) {
        return Err(EngineError::BinOutsideBundle {
            bin: bin_name.clone(),
            resolved: canonical_resolved.display().to_string(),
            bin_dir: canonical_bin_dir.display().to_string(),
        });
    }

    // --- Regular file check: reject symlinks that escape, FIFOs, dirs, devices ---

    let metadata = std::fs::symlink_metadata(&bin_path).map_err(|e| {
        EngineError::Internal(format!(
            "failed to stat resolved binary {}: {e}",
            bin_path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(EngineError::BinNotRegularFile {
            bin: bin_name.clone(),
        });
    }
    if maximum_bytes.is_some_and(|limit| metadata.len() > limit) {
        return Err(EngineError::Internal(format!(
            "guest bundle payload `{bin_name}` exceeds its admitted byte ceiling"
        )));
    }

    let manifest_ref_path = bundle_root
        .join(crate::AI_DIR)
        .join("refs")
        .join("bundles")
        .join("manifest");

    require_executor_manifest_ref(&manifest_ref_path, bundle_root, &bin_name)?;

    let signed_manifest_ref = read_executor_manifest_ref(&manifest_ref_path, bundle_root)?;
    let verified_manifest_ref = crate::executor_resolution::verify_signed_manifest_ref_from(
        &signed_manifest_ref,
        crate::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN,
        signers,
        root_trust_class,
    )
    .map_err(|error| match error {
        crate::executor_resolution::ExecutorResolutionError::ManifestSignerRefused { refusal } => {
            EngineError::Trust(refusal)
        }
        crate::executor_resolution::ExecutorResolutionError::ManifestSignerUntrusted {
            fingerprint,
        } => EngineError::BinUntrusted {
            bin: bin_name.clone(),
            fingerprint,
        },
        other => EngineError::BinManifestInvalid {
            bin: bin_name.clone(),
            reason: other.to_string(),
        },
    })?;
    if !is_dispatchable_trust_class(verified_manifest_ref.trust_class) {
        return Err(EngineError::BinUntrusted {
            bin: bin_name.clone(),
            fingerprint: verified_manifest_ref.signer_fingerprint.clone(),
        });
    }
    let manifest_hash = verified_manifest_ref.manifest_hash.clone();

    let objects_dir = bundle_root.join(crate::AI_DIR).join("objects");
    let cas = lillux::cas::CasStore::new(objects_dir);

    let manifest_value =
        load_executor_cas_object_bounded(&cas, &manifest_hash, MAX_EXECUTOR_MANIFEST_OBJECT_BYTES)
            .map_err(|e| {
                EngineError::Internal(format!(
                    "CAS read error for manifest {manifest_hash}: {e:#}"
                ))
            })?
            .ok_or_else(|| EngineError::BinManifestMissing {
                bundle_root: bundle_root.display().to_string(),
            })?;

    let item_source_hashes = crate::executor_resolution::verify_executor_manifest_object(
        &manifest_value,
        &manifest_hash,
    )
    .map_err(|error| EngineError::BinManifestInvalid {
        bin: bin_name.clone(),
        reason: error.to_string(),
    })?;

    let item_source_hash =
        item_source_hashes
            .get(&item_ref)
            .ok_or_else(|| EngineError::BinNotInManifest {
                bin: bin_name.clone(),
                triple: triple.to_string(),
            })?;

    let item_source = load_executor_cas_object_bounded(
        &cas,
        item_source_hash,
        MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES,
    )
    .map_err(|e| {
        EngineError::Internal(format!(
            "CAS read error for item_source {item_source_hash}: {e:#}"
        ))
    })?
    .ok_or_else(|| {
        EngineError::Internal(format!(
            "item_source {item_source_hash} for {item_ref} not found in CAS"
        ))
    })?;

    let (signed_sidecar_fingerprint, signed_sidecar) =
        verify_item_source_sidecar(&bin_name, &bin_path, &item_ref, &item_source, signers)?;

    let (content_blob_hash, signed_mode) = crate::executor_resolution::verify_executor_item_source(
        &item_source,
        item_source_hash,
        &item_ref,
    )
    .map_err(|error| EngineError::BinManifestInvalid {
        bin: bin_name.clone(),
        reason: error.to_string(),
    })?;
    verify_installed_mode(&bin_name, &bin_path, signed_mode)?;

    let blob_bytes = match maximum_bytes {
        Some(limit) => cas.get_blob_bounded(&content_blob_hash, limit),
        None => cas.get_blob(&content_blob_hash),
    }
    .map_err(|error| EngineError::BinManifestInvalid {
        bin: bin_name.clone(),
        reason: format!("read content blob {content_blob_hash}: {error:#}"),
    })?
    .ok_or_else(|| EngineError::BinManifestInvalid {
        bin: bin_name.clone(),
        reason: format!("content blob {content_blob_hash} is missing from bundle CAS"),
    })?;
    let computed_blob_hash = lillux::sha256_hex(&blob_bytes);
    if computed_blob_hash != content_blob_hash {
        return Err(EngineError::BinHashMismatch {
            bin: bin_name.clone(),
            declared: content_blob_hash.clone(),
            computed: computed_blob_hash,
        });
    }

    let bin_bytes = match maximum_bytes {
        Some(limit) => lillux::secure_fs::read_regular_file_bounded_no_follow(&bin_path, limit),
        None => std::fs::read(&bin_path).map_err(anyhow::Error::from),
    }
    .map_err(|e| {
        EngineError::Internal(format!(
            "failed to read binary {}: {e:#}",
            bin_path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(&bin_bytes);
    let computed_hash = format!("{:x}", hasher.finalize());

    if computed_hash != content_blob_hash {
        return Err(EngineError::BinHashMismatch {
            bin: bin_name.clone(),
            declared: content_blob_hash,
            computed: computed_hash,
        });
    }
    if bin_bytes != blob_bytes {
        return Err(EngineError::BinHashMismatch {
            bin: bin_name.clone(),
            declared: content_blob_hash,
            computed: computed_hash,
        });
    }

    let signer_fingerprint = verified_manifest_ref.signer_fingerprint;
    if signer_fingerprint != signed_sidecar_fingerprint {
        return Err(EngineError::BinSidecarInvalid {
            bin: bin_name,
            reason: format!(
                "sidecar signer `{signed_sidecar_fingerprint}` does not match signed manifest-ref signer `{signer_fingerprint}`"
            ),
        });
    }

    Ok(VerifiedBundleBinary {
        identity: ResolvedBinary {
            absolute_path: bin_path,
            content_hash: computed_hash,
            manifest_hash,
            item_source_hash: item_source_hash.clone(),
            signer_fingerprint,
            target_triple: triple.to_owned(),
        },
        source_proof: BundlePayloadSourceProof {
            selected_item_ref: item_ref,
            signed_manifest_ref: signed_manifest_ref.into_bytes(),
            manifest_object: manifest_value,
            item_source_object: item_source,
            signed_sidecar,
        },
        expected_mode: signed_mode,
    })
}

/// Verify the complete node-installed executable set for a bundle.
///
/// If a bundle ships `.ryeos/bin`, the only accepted authorization chain is the
/// current signed executor-manifest ref format. Every manifest entry must name
/// one regular on-disk executable and its regular signed ItemSource sidecar;
/// every executable and sidecar on disk must be named by that manifest. The
/// manifest object, ItemSource objects, CAS blobs, sidecars, file bytes, Unix
/// modes, and signer continuity are all checked before the bundle is admitted.
pub fn verify_bundle_executor_manifest(
    bundle_root: &Path,
    node_trust_store: &TrustStore,
) -> Result<(), EngineError> {
    verify_bundle_executor_manifest_items(bundle_root, node_trust_store).map(|_| ())
}

/// Verify the executable set and retain its signed manifest identity for a
/// multi-reader bundle-generation snapshot.
pub fn verify_bundle_executor_manifest_identity(
    bundle_root: &Path,
    node_trust_store: &TrustStore,
) -> Result<Option<BundleExecutorManifestIdentity>, EngineError> {
    verify_bundle_executor_manifest_items(bundle_root, node_trust_store)
        .map(|verified| verified.identity)
}

/// Re-verify only the signed executor-manifest reference identity. Generation
/// guards use this after initial full admission to detect replacement without
/// re-hashing every executable on every launch.
pub fn verify_bundle_executor_manifest_ref_identity(
    bundle_root: &Path,
    node_trust_store: &TrustStore,
) -> Result<Option<BundleExecutorManifestIdentity>, EngineError> {
    let ai_dir = bundle_root.join(crate::AI_DIR);
    let bin_root = ai_dir.join("bin");
    let manifest_ref_path = ai_dir.join("refs").join("bundles").join("manifest");
    let bin_exists = match std::fs::symlink_metadata(&bin_root) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(_) => {
            return Err(bundle_executor_error(
                bundle_root,
                format!("{} must be a regular directory", bin_root.display()),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(bundle_executor_error(
                bundle_root,
                format!("stat {}: {error}", bin_root.display()),
            ));
        }
    };
    let manifest_ref_exists = match std::fs::symlink_metadata(&manifest_ref_path) {
        Ok(metadata) if metadata.file_type().is_file() => true,
        Ok(_) => {
            return Err(bundle_executor_error(
                bundle_root,
                format!("{} must be a regular file", manifest_ref_path.display()),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(bundle_executor_error(
                bundle_root,
                format!("stat {}: {error}", manifest_ref_path.display()),
            ));
        }
    };
    if !bin_exists && !manifest_ref_exists {
        return Ok(None);
    }
    if bin_exists && !manifest_ref_exists {
        return Err(EngineError::BinManifestMissing {
            bundle_root: bundle_root.display().to_string(),
        });
    }
    let signed_manifest_ref = read_executor_manifest_ref(&manifest_ref_path, bundle_root)?;
    let verified = crate::executor_resolution::verify_signed_executor_manifest_ref_trusted(
        &signed_manifest_ref,
        node_trust_store,
        TrustClass::TrustedBundle,
    )
    .map_err(|error| match error {
        crate::executor_resolution::ExecutorResolutionError::ManifestSignerRefused { refusal } => {
            EngineError::Trust(refusal)
        }
        other => bundle_executor_error(bundle_root, other.to_string()),
    })?;
    if !is_dispatchable_trust_class(verified.trust_class) {
        return Err(EngineError::BinUntrusted {
            bin: bundle_root.display().to_string(),
            fingerprint: verified.signer_fingerprint,
        });
    }
    Ok(Some(BundleExecutorManifestIdentity {
        manifest_hash: verified.manifest_hash,
        signer_fingerprint: verified.signer_fingerprint,
    }))
}

/// Content identity of every signed executable one bundle ships, for every
/// target triple, keyed by executor item ref (`bin/<triple>/<name>`). The
/// bundle passes the same complete verification as
/// [`verify_bundle_executor_manifest`] first. Reads only: nothing is copied,
/// sealed or executed.
pub fn verified_bundle_payload_hashes(
    bundle_root: &Path,
    node_trust_store: &TrustStore,
) -> Result<std::collections::BTreeMap<String, String>, EngineError> {
    verify_bundle_executor_manifest_items(bundle_root, node_trust_store)
        .map(|verified| verified.content_hashes)
}

/// The executor item ref a bundle's `bin:<name>` resolves to on this host.
pub fn host_executor_item_ref(name: &str) -> String {
    format!("bin/{}/{name}", env!("RYEOS_ENGINE_HOST_TRIPLE"))
}

/// Verify every admitted bundle's executable set and require each
/// native-executor identity to resolve to exactly one signed executable.
///
/// Native executor references are globally addressed as
/// `native:<bare-name>` at launch time, with the target triple supplied by the
/// node, so bundle-root order must never choose between two different
/// executables published as the same `bin/<target-triple>/<bare-name>`
/// identity. Two bundles may nevertheless carry that identity when every copy
/// has the same signed ItemSource (same content, mode and item ref): there is
/// nothing to choose between, so the first owner is kept. Copies whose signed
/// ItemSources differ in any way are refused. Checking every target triple at
/// admission time keeps a bundle set portable: a collision cannot remain
/// dormant merely because the current node has a different host triple.
pub fn verify_bundle_executor_manifests(
    bundle_roots: &[PathBuf],
    node_trust_store: &TrustStore,
) -> Result<(), EngineError> {
    let mut owners: HashMap<String, (&Path, String)> = HashMap::new();

    for bundle_root in bundle_roots {
        let mut item_sources: Vec<(String, String)> =
            verify_bundle_executor_manifest_items(bundle_root, node_trust_store)?
                .item_sources
                .into_iter()
                .collect();
        item_sources.sort_unstable();
        for (item_ref, item_source_hash) in item_sources {
            match owners.get(&item_ref) {
                None => {
                    owners.insert(item_ref, (bundle_root.as_path(), item_source_hash));
                }
                Some((_, first_hash)) if *first_hash == item_source_hash => {}
                Some((first_root, _)) => {
                    return Err(EngineError::BinManifestInvalid {
                        bin: item_ref.clone(),
                        reason: format!(
                            "native executor identity `{item_ref}` is published by both {} and {} with differing signed item sources; each target-triple/name identity must resolve to exactly one signed executable",
                            first_root.display(),
                            bundle_root.display(),
                        ),
                    });
                }
            }
        }
    }

    Ok(())
}

fn verify_bundle_executor_manifest_items(
    bundle_root: &Path,
    node_trust_store: &TrustStore,
) -> Result<VerifiedBundleExecutorSet, EngineError> {
    let ai_dir = bundle_root.join(crate::AI_DIR);
    require_regular_bundle_ai_tree(bundle_root, &ai_dir, true)?;
    let bin_root = ai_dir.join("bin");
    let manifest_ref_path = ai_dir.join("refs").join("bundles").join("manifest");

    let bin_root_metadata = match std::fs::symlink_metadata(&bin_root) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                return Err(bundle_executor_error(
                    bundle_root,
                    format!("{} must be a regular directory", bin_root.display()),
                ));
            }
            Some(metadata)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(bundle_executor_error(
                bundle_root,
                format!("stat {}: {error}", bin_root.display()),
            ));
        }
    };
    let manifest_ref_exists = match std::fs::symlink_metadata(&manifest_ref_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
                return Err(bundle_executor_error(
                    bundle_root,
                    format!("{} must be a regular file", manifest_ref_path.display()),
                ));
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(bundle_executor_error(
                bundle_root,
                format!("stat {}: {error}", manifest_ref_path.display()),
            ));
        }
    };

    if bin_root_metadata.is_none() && !manifest_ref_exists {
        return Ok(VerifiedBundleExecutorSet {
            identity: None,
            item_sources: HashMap::new(),
            content_hashes: std::collections::BTreeMap::new(),
        });
    }
    if !manifest_ref_exists {
        return Err(EngineError::BinManifestMissing {
            bundle_root: bundle_root.display().to_string(),
        });
    }

    let signed_manifest_ref = read_executor_manifest_ref(&manifest_ref_path, bundle_root)?;
    let verified_manifest_ref =
        crate::executor_resolution::verify_signed_executor_manifest_ref_trusted(
            &signed_manifest_ref,
            node_trust_store,
            TrustClass::TrustedBundle,
        )
        .map_err(|error| match error {
            crate::executor_resolution::ExecutorResolutionError::ManifestSignerUntrusted {
                fingerprint,
            } => EngineError::BinUntrusted {
                bin: bundle_root.display().to_string(),
                fingerprint,
            },
            crate::executor_resolution::ExecutorResolutionError::ManifestSignerRefused {
                refusal,
            } => EngineError::Trust(refusal),
            other => bundle_executor_error(bundle_root, other.to_string()),
        })?;
    if !is_dispatchable_trust_class(verified_manifest_ref.trust_class) {
        return Err(EngineError::BinUntrusted {
            bin: bundle_root.display().to_string(),
            fingerprint: verified_manifest_ref.signer_fingerprint,
        });
    }

    let cas = lillux::cas::CasStore::new(ai_dir.join("objects"));
    let manifest_value = load_executor_cas_object_bounded(
        &cas,
        &verified_manifest_ref.manifest_hash,
        MAX_EXECUTOR_MANIFEST_OBJECT_BYTES,
    )
    .map_err(|error| {
        bundle_executor_error(
            bundle_root,
            format!(
                "read executor manifest object {}: {error:#}",
                verified_manifest_ref.manifest_hash
            ),
        )
    })?
    .ok_or_else(|| {
        bundle_executor_error(
            bundle_root,
            format!(
                "executor manifest object {} is missing from bundle CAS",
                verified_manifest_ref.manifest_hash
            ),
        )
    })?;
    let item_source_hashes = crate::executor_resolution::verify_executor_manifest_object(
        &manifest_value,
        &verified_manifest_ref.manifest_hash,
    )
    .map_err(|error| bundle_executor_error(bundle_root, error.to_string()))?;

    let expected_item_refs: HashSet<String> = item_source_hashes.keys().cloned().collect();
    let mut ordered_item_refs: Vec<&String> = item_source_hashes.keys().collect();
    ordered_item_refs.sort_unstable();
    let mut content_hashes = std::collections::BTreeMap::new();
    for item_ref in ordered_item_refs {
        let (triple, bin_name) = parse_executor_item_ref(item_ref).map_err(|detail| {
            bundle_executor_error(
                bundle_root,
                format!("invalid executor item ref `{item_ref}`: {detail}"),
            )
        })?;
        let bin_path = bin_root.join(triple).join(bin_name);
        require_regular_artifact(bundle_root, &bin_path, "installed executable")?;

        let item_source_hash = &item_source_hashes[item_ref];
        let item_source = load_executor_cas_object_bounded(
            &cas,
            item_source_hash,
            MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES,
        )
        .map_err(|error| {
            bundle_executor_error(
                bundle_root,
                format!("read ItemSource {item_source_hash} for {item_ref}: {error:#}"),
            )
        })?
        .ok_or_else(|| {
            bundle_executor_error(
                bundle_root,
                format!("ItemSource {item_source_hash} for {item_ref} is missing from CAS"),
            )
        })?;
        let (sidecar_signer, _) = verify_item_source_sidecar(
            bin_name,
            &bin_path,
            item_ref,
            &item_source,
            SignerSource::TrustStore(node_trust_store),
        )?;
        if sidecar_signer != verified_manifest_ref.signer_fingerprint {
            return Err(EngineError::BinSidecarInvalid {
                bin: bin_name.to_string(),
                reason: format!(
                    "sidecar signer `{sidecar_signer}` does not match signed manifest-ref signer `{}`",
                    verified_manifest_ref.signer_fingerprint
                ),
            });
        }

        let (blob_hash, signed_mode) = crate::executor_resolution::verify_executor_item_source(
            &item_source,
            item_source_hash,
            item_ref,
        )
        .map_err(|error| bundle_executor_error(bundle_root, error.to_string()))?;
        verify_installed_mode(bin_name, &bin_path, signed_mode)?;

        let blob_bytes = cas
            .get_blob(&blob_hash)
            .map_err(|error| {
                bundle_executor_error(
                    bundle_root,
                    format!("read content blob {blob_hash} for {item_ref}: {error:#}"),
                )
            })?
            .ok_or_else(|| {
                bundle_executor_error(
                    bundle_root,
                    format!("content blob {blob_hash} for {item_ref} is missing from CAS"),
                )
            })?;
        let actual_blob_hash = lillux::sha256_hex(&blob_bytes);
        if actual_blob_hash != blob_hash {
            return Err(EngineError::BinHashMismatch {
                bin: bin_name.to_string(),
                declared: blob_hash,
                computed: actual_blob_hash,
            });
        }

        let installed_bytes = std::fs::read(&bin_path).map_err(|error| {
            bundle_executor_error(
                bundle_root,
                format!("read installed executable {}: {error}", bin_path.display()),
            )
        })?;
        let installed_hash = lillux::sha256_hex(&installed_bytes);
        if installed_hash != blob_hash || installed_bytes != blob_bytes {
            return Err(EngineError::BinHashMismatch {
                bin: bin_name.to_string(),
                declared: blob_hash,
                computed: installed_hash,
            });
        }
        content_hashes.insert(item_ref.clone(), blob_hash);
    }

    let mut installed_item_refs = HashSet::new();
    let mut installed_sidecar_refs = HashSet::new();
    if bin_root_metadata.is_some() {
        for triple_entry in sorted_dir_entries(&bin_root, bundle_root)? {
            let triple_type = triple_entry.file_type().map_err(|error| {
                bundle_executor_error(
                    bundle_root,
                    format!("inspect {}: {error}", triple_entry.path().display()),
                )
            })?;
            let triple = triple_entry.file_name().into_string().map_err(|_| {
                bundle_executor_error(bundle_root, "binary triple directory is not UTF-8")
            })?;
            if triple_type.is_symlink()
                || !triple_type.is_dir()
                || !is_safe_executor_path_segment(&triple)
            {
                return Err(bundle_executor_error(
                    bundle_root,
                    format!(
                        "{} must be a regular, safely named target-triple directory",
                        triple_entry.path().display()
                    ),
                ));
            }

            for artifact in sorted_dir_entries(&triple_entry.path(), bundle_root)? {
                let artifact_type = artifact.file_type().map_err(|error| {
                    bundle_executor_error(
                        bundle_root,
                        format!("inspect {}: {error}", artifact.path().display()),
                    )
                })?;
                if artifact_type.is_symlink() || !artifact_type.is_file() {
                    return Err(bundle_executor_error(
                        bundle_root,
                        format!("{} must be a regular file", artifact.path().display()),
                    ));
                }
                let artifact_name = artifact.file_name().into_string().map_err(|_| {
                    bundle_executor_error(bundle_root, "binary artifact name is not UTF-8")
                })?;
                let (bin_name, is_sidecar) = match artifact_name.strip_suffix(".item_source.json") {
                    Some(bin_name) => (bin_name, true),
                    None => (artifact_name.as_str(), false),
                };
                if !is_safe_executor_path_segment(bin_name) {
                    return Err(bundle_executor_error(
                        bundle_root,
                        format!("unsafe binary artifact name `{artifact_name}`"),
                    ));
                }
                let item_ref = format!("bin/{triple}/{bin_name}");
                if !expected_item_refs.contains(&item_ref) {
                    return Err(bundle_executor_error(
                        bundle_root,
                        format!(
                            "on-disk executable artifact {} is not authorized by the signed executor manifest",
                            artifact.path().display()
                        ),
                    ));
                }
                if is_sidecar {
                    installed_sidecar_refs.insert(item_ref);
                } else {
                    installed_item_refs.insert(item_ref);
                }
            }
        }
    }

    if installed_item_refs != expected_item_refs || installed_sidecar_refs != expected_item_refs {
        return Err(bundle_executor_error(
            bundle_root,
            "signed executor manifest, installed executables, and ItemSource sidecars do not form a one-to-one set",
        ));
    }

    Ok(VerifiedBundleExecutorSet {
        identity: Some(BundleExecutorManifestIdentity {
            manifest_hash: verified_manifest_ref.manifest_hash,
            signer_fingerprint: verified_manifest_ref.signer_fingerprint,
        }),
        item_sources: item_source_hashes
            .iter()
            .map(|(item_ref, hash)| (item_ref.clone(), hash.clone()))
            .collect(),
        content_hashes,
    })
}

fn bundle_executor_error(bundle_root: &Path, reason: impl Into<String>) -> EngineError {
    EngineError::BinManifestInvalid {
        bin: bundle_root.display().to_string(),
        reason: reason.into(),
    }
}

fn read_executor_manifest_ref(path: &Path, bundle_root: &Path) -> Result<String, EngineError> {
    let bytes = lillux::read_regular_file_bounded_no_follow(
        path,
        crate::executor_resolution::MAX_EXECUTOR_MANIFEST_REF_BYTES,
    )
    .map_err(|error| {
        bundle_executor_error(
            bundle_root,
            format!(
                "read bounded executor manifest ref {}: {error:#}",
                path.display()
            ),
        )
    })?;
    String::from_utf8(bytes).map_err(|error| {
        bundle_executor_error(
            bundle_root,
            format!(
                "executor manifest ref {} is not UTF-8: {error}",
                path.display()
            ),
        )
    })
}

/// Require the entire bundle `.ryeos` control tree to remain inside the admitted
/// generation. In particular, CAS objects must not be reached through an
/// ancestor symlink whose target can change independently after installation.
fn require_regular_bundle_ai_tree(
    bundle_root: &Path,
    path: &Path,
    tree_root: bool,
) -> Result<(), EngineError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        bundle_executor_error(
            bundle_root,
            format!("stat bundle control-tree path {}: {error}", path.display()),
        )
    })?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(bundle_executor_error(
            bundle_root,
            format!("bundle control tree contains symlink at {}", path.display()),
        ));
    }
    if file_type.is_dir() {
        for entry in sorted_dir_entries(path, bundle_root)? {
            require_regular_bundle_ai_tree(bundle_root, &entry.path(), false)?;
        }
        return Ok(());
    }
    if !tree_root && file_type.is_file() {
        return Ok(());
    }

    Err(bundle_executor_error(
        bundle_root,
        if tree_root {
            format!(
                "bundle control tree root must be a real directory at {}",
                path.display()
            )
        } else {
            format!(
                "bundle control tree contains non-regular entry at {}",
                path.display()
            )
        },
    ))
}

fn require_executor_manifest_ref(
    path: &Path,
    bundle_root: &Path,
    bin_name: &str,
) -> Result<(), EngineError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_symlink() && metadata.file_type().is_file() => {
            Ok(())
        }
        Ok(_) => Err(EngineError::BinManifestInvalid {
            bin: bin_name.to_string(),
            reason: format!("{} must be a regular file", path.display()),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(EngineError::BinManifestMissing {
                bundle_root: bundle_root.display().to_string(),
            })
        }
        Err(error) => Err(EngineError::BinManifestInvalid {
            bin: bin_name.to_string(),
            reason: format!("stat {}: {error}", path.display()),
        }),
    }
}

fn require_regular_artifact(
    bundle_root: &Path,
    path: &Path,
    artifact_kind: &str,
) -> Result<(), EngineError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        bundle_executor_error(
            bundle_root,
            format!("stat {artifact_kind} {}: {error}", path.display()),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(bundle_executor_error(
            bundle_root,
            format!("{artifact_kind} {} must be a regular file", path.display()),
        ));
    }
    Ok(())
}

fn sorted_dir_entries(
    path: &Path,
    bundle_root: &Path,
) -> Result<Vec<std::fs::DirEntry>, EngineError> {
    let mut entries = std::fs::read_dir(path)
        .map_err(|error| {
            bundle_executor_error(bundle_root, format!("read {}: {error}", path.display()))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            bundle_executor_error(bundle_root, format!("read {}: {error}", path.display()))
        })?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    Ok(entries)
}

fn parse_executor_item_ref(item_ref: &str) -> Result<(&str, &str), &'static str> {
    let mut parts = item_ref.split('/');
    if parts.next() != Some("bin") {
        return Err("must start with `bin/`");
    }
    let triple = parts.next().ok_or("missing target triple")?;
    let bin_name = parts.next().ok_or("missing binary name")?;
    if parts.next().is_some()
        || !is_safe_executor_path_segment(triple)
        || !is_safe_executor_path_segment(bin_name)
    {
        return Err("must be exactly `bin/<safe-triple>/<safe-name>`");
    }
    Ok((triple, bin_name))
}

fn is_safe_executor_path_segment(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('.')
        && !value.contains("..")
        && !value.contains('/')
        && !value.contains('\\')
        && !value.chars().any(char::is_whitespace)
        && !value.chars().any(char::is_control)
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(unix)]
fn verify_installed_mode(
    bin_name: &str,
    bin_path: &Path,
    signed_mode: u32,
) -> Result<(), EngineError> {
    use std::os::unix::fs::PermissionsExt;

    let actual_mode = std::fs::symlink_metadata(bin_path)
        .map_err(|error| EngineError::BinManifestInvalid {
            bin: bin_name.to_string(),
            reason: format!("stat {} for Unix mode: {error}", bin_path.display()),
        })?
        .permissions()
        .mode()
        & 0o7777;
    if actual_mode != signed_mode {
        return Err(EngineError::BinManifestInvalid {
            bin: bin_name.to_string(),
            reason: format!(
                "installed Unix mode {actual_mode:#o} does not match signed mode {signed_mode:#o}"
            ),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_installed_mode(
    _bin_name: &str,
    _bin_path: &Path,
    _signed_mode: u32,
) -> Result<(), EngineError> {
    Ok(())
}

fn find_qualified_target_bundle(
    target_name: &str,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
) -> Result<(PathBuf, crate::plan_builder::SignedBundleManifestIdentity), EngineError> {
    let mut searched = Vec::new();
    let mut skipped = Vec::new();
    let mut matches = Vec::new();

    for root in &roots.ordered {
        let ItemSourceRoot::Bundle {
            name: registered_name,
        } = &root.identity
        else {
            continue;
        };
        let Some(bundle_root) = root.content_root.clone() else {
            skipped.push(format!(
                "registered bundle {registered_name:?} has no content authority"
            ));
            continue;
        };
        if root.space != ItemSpace::Bundle || root.ai_root != bundle_root.join(crate::AI_DIR) {
            skipped.push(format!(
                "registered bundle {registered_name:?} has incoherent typed roots"
            ));
            continue;
        }
        searched.push(bundle_root.display().to_string());
        // Skip bundles whose signed manifest doesn't verify: an unverifiable
        // manifest can't be a trusted target, and one malformed/unsigned bundle
        // in the registered set must not break qualified resolution of others.
        // The reason is retained so a broken registration surfaces in the
        // not-found diagnostic rather than looking like a genuine absence.
        match crate::plan_builder::verify_bundle_source_manifest_identity(
            &bundle_root,
            registered_name,
            trust_store,
        ) {
            Ok(manifest) if registered_name == target_name => {
                matches.push((bundle_root, manifest));
            }
            Ok(_) => {}
            Err(reason) => skipped.push(reason.to_string()),
        }
    }

    match matches.len() {
        0 => Err(EngineError::QualifiedBinBundleNotFound {
            bundle: target_name.to_string(),
            searched,
            skipped,
        }),
        1 => Ok(matches.pop().expect("len checked above")),
        _ => Err(EngineError::QualifiedBinBundleAmbiguous {
            bundle: target_name.to_string(),
            roots: matches.into_iter().map(|(root, _)| root).collect(),
        }),
    }
}

fn ensure_qualified_binary_dependency(
    source: &crate::plan_builder::SignedBundleManifestIdentity,
    target: &crate::plan_builder::SignedBundleManifestIdentity,
) -> Result<(), EngineError> {
    if source.name == target.name {
        return Ok(());
    }
    let mut source_needs = source
        .requires_kinds
        .iter()
        .chain(source.uses_kinds.iter())
        .map(|entry| crate::bundle_requirement::kind_requirement_name(entry));
    if source_needs.any(|kind| {
        target
            .provides_kinds
            .iter()
            .any(|provided| provided == kind)
    }) {
        return Ok(());
    }

    Err(EngineError::QualifiedBinDependencyMissing {
        source_bundle: source.name.clone(),
        target_bundle: target.name.clone(),
    })
}

fn validate_bundle_name(name: &str, raw_ref: &str) -> Result<(), EngineError> {
    crate::protocol_vocabulary::validate_bundle_name(name).map_err(|error| {
        EngineError::InvalidBinPrefix {
            raw: raw_ref.to_string(),
            detail: error.to_string(),
        }
    })
}

fn verify_item_source_sidecar(
    bin_name: &str,
    bin_path: &Path,
    expected_item_ref: &str,
    item_source: &serde_json::Value,
    signers: SignerSource<'_>,
) -> Result<(String, Vec<u8>), EngineError> {
    let sidecar_path = bin_path.with_file_name(format!("{bin_name}.item_source.json"));
    let sidecar_metadata =
        std::fs::symlink_metadata(&sidecar_path).map_err(|e| EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: format!("stat {}: {e}", sidecar_path.display()),
        })?;
    if sidecar_metadata.file_type().is_symlink() || !sidecar_metadata.file_type().is_file() {
        return Err(EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: format!("{} must be a regular file", sidecar_path.display()),
        });
    }
    let signed_bytes = lillux::read_regular_file_bounded_no_follow(&sidecar_path, 1024 * 1024)
        .map_err(|error| EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: format!("read {}: {error:#}", sidecar_path.display()),
        })?;
    let fingerprint = verify_item_source_sidecar_bytes(
        bin_name,
        &sidecar_path,
        expected_item_ref,
        item_source,
        &signed_bytes,
        signers,
    )?;
    Ok((fingerprint, signed_bytes))
}

/// The single strict sidecar parser for live installed bytes and retained CAS
/// bytes. A historical caller supplies an already-attested key
/// ([`SignerSource::Key`]) and no standing is judged; this function never
/// elevates that key to a current trusted publisher. A live caller supplies
/// the node trust store, and the signer must stand for the sidecar's content
/// hash.
fn verify_item_source_sidecar_bytes(
    bin_name: &str,
    sidecar_path: &Path,
    expected_item_ref: &str,
    item_source: &serde_json::Value,
    signed_bytes: &[u8],
    signers: SignerSource<'_>,
) -> Result<String, EngineError> {
    let signed =
        std::str::from_utf8(signed_bytes).map_err(|error| EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: format!("{} is not UTF-8: {error}", sidecar_path.display()),
        })?;

    let (signature_line, body) =
        signed
            .split_once('\n')
            .ok_or_else(|| EngineError::BinSidecarInvalid {
                bin: bin_name.to_string(),
                reason: format!(
                    "{} must contain one signature header and a canonical JSON body",
                    sidecar_path.display()
                ),
            })?;
    if !signature_line.starts_with("# ryeos:signed:") || signature_line.trim_end() != signature_line
    {
        return Err(EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: "signature header is not in canonical `# ryeos:signed:` form".to_string(),
        });
    }
    let header =
        lillux::signature::parse_signature_line(signature_line, "#", None).ok_or_else(|| {
            EngineError::BinSidecarInvalid {
                bin: bin_name.to_string(),
                reason: format!(
                    "missing or malformed signature line in {}",
                    sidecar_path.display()
                ),
            }
        })?;
    if !is_lower_sha256(&header.signer_fingerprint)
        || !is_lower_sha256(&header.content_hash)
        || !crate::executor_resolution::has_canonical_signature_timestamp_shape(&header.timestamp)
    {
        return Err(EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: "signature header fields are not canonical".to_string(),
        });
    }
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(&header.signature_b64)
        .map_err(|_| EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: "signature must use canonical standard base64".to_string(),
        })?;
    if signature_bytes.len() != 64
        || base64::engine::general_purpose::STANDARD.encode(&signature_bytes)
            != header.signature_b64
    {
        return Err(EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: "signature must be one canonical Ed25519 signature".to_string(),
        });
    }

    signers
        .judge_standing(&header.signer_fingerprint, &header.content_hash)
        .map_err(EngineError::Trust)?;
    let Some(verifying_key) = signers.verifying_key(&header.signer_fingerprint) else {
        return Err(EngineError::BinUntrusted {
            bin: bin_name.to_string(),
            fingerprint: header.signer_fingerprint,
        });
    };
    let actual_fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    if actual_fingerprint != header.signer_fingerprint {
        return Err(EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: "trusted-key lookup returned a key with a different fingerprint".to_string(),
        });
    }

    if !lillux::signature::is_valid_signature_for(
        &header.content_hash,
        &header.signature_b64,
        &header.signer_fingerprint,
        body,
        &verifying_key,
        &actual_fingerprint,
    ) {
        return Err(EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: "signature verification failed".to_string(),
        });
    }
    signers
        .judge_retained_holding(&header.signer_fingerprint, &header.content_hash)
        .map_err(EngineError::Trust)?;

    let canonical_item_source = lillux::cas::canonical_json(item_source).map_err(|error| {
        EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: format!("item_source cannot be canonicalized: {error}"),
        }
    })?;
    if body != canonical_item_source {
        return Err(EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: "signed sidecar body does not match CAS item_source object".to_string(),
        });
    }

    let actual_item_ref = item_source
        .get("item_ref")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    if actual_item_ref != expected_item_ref {
        return Err(EngineError::BinSidecarInvalid {
            bin: bin_name.to_string(),
            reason: format!(
                "item_source item_ref `{actual_item_ref}` does not match resolved binary ref `{expected_item_ref}`"
            ),
        });
    }

    Ok(actual_fingerprint)
}

/// Validate a binary name for both `bin:<name>` and `bin/<triple>/<name>`.
///
/// Rejects:
///   - empty
///   - any `/`
///   - any `..` segment
///   - leading `.` (hidden file)
///   - any control char or NUL
///   - spaces
pub(crate) fn validate_bin_name(name: &str, raw_ref: &str) -> Result<(), EngineError> {
    if name.is_empty() {
        return Err(EngineError::InvalidBinPrefix {
            raw: raw_ref.to_string(),
            detail: "no binary name after prefix".into(),
        });
    }
    if name.contains('/') {
        return Err(EngineError::InvalidBinPrefix {
            raw: raw_ref.to_string(),
            detail: "binary name must not contain slashes".into(),
        });
    }
    if name.contains("..") {
        return Err(EngineError::InvalidBinPrefix {
            raw: raw_ref.to_string(),
            detail: "binary name must not contain path traversal (`..`)".into(),
        });
    }
    if name.starts_with('.') {
        return Err(EngineError::InvalidBinPrefix {
            raw: raw_ref.to_string(),
            detail: "binary name must not start with `.` (hidden file)".into(),
        });
    }
    if name.contains(' ') {
        return Err(EngineError::InvalidBinPrefix {
            raw: raw_ref.to_string(),
            detail: "binary name must not contain spaces — put subcommand args in the YAML's `args` list".into(),
        });
    }
    if name.chars().any(|c| c.is_control() || c == '\0') {
        return Err(EngineError::InvalidBinPrefix {
            raw: raw_ref.to_string(),
            detail: "binary name must not contain control characters".into(),
        });
    }
    Ok(())
}

/// Decide whether the signature-verified manifest ref's effective trust class
/// is high enough to dispatch the binary.
///
/// Both `TrustedBundle` and `TrustedProject` are dispatchable. The
/// effective tier is already the `min` of trusted bundle-publisher
/// authorization and the descriptor's `root_trust_class`.
/// A `TrustedProject` here therefore means a system-signed binary
/// reached through a user/project-tier descriptor — safe to run.
/// Anything weaker (`UntrustedProject`, `Unsigned`) must be refused.
fn is_dispatchable_trust_class(tc: TrustClass) -> bool {
    matches!(tc, TrustClass::TrustedBundle | TrustClass::TrustedProject)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{LogicalProject, LogicalProjectAbsence};
    use crate::item_resolution::{ResolutionRoot, ResolutionRoots};
    use crate::trust::{TrustStore, TrustedSigner};
    use lillux::crypto::SigningKey;

    #[test]
    fn only_trusted_effective_classes_are_dispatchable() {
        assert!(is_dispatchable_trust_class(TrustClass::TrustedBundle));
        assert!(is_dispatchable_trust_class(TrustClass::TrustedProject));
        assert!(!is_dispatchable_trust_class(TrustClass::UntrustedProject));
        assert!(!is_dispatchable_trust_class(TrustClass::Unsigned));
    }

    /// Build a minimally valid bundle in `bundle_root` containing a
    /// single binary named `bin_name`, its CAS-stored item_source/manifest,
    /// and the signed `refs/bundles/manifest` pointer. Returns the signer
    /// fingerprint and signing key used for both trust anchors.
    fn write_resolver_fixture(bundle_root: &Path, bin_name: &str) -> (String, SigningKey) {
        write_resolver_fixture_for_triple(bundle_root, bin_name, env!("RYEOS_ENGINE_HOST_TRIPLE"))
    }

    fn write_resolver_fixture_for_triple(
        bundle_root: &Path,
        bin_name: &str,
        triple: &str,
    ) -> (String, SigningKey) {
        write_resolver_fixture_for_triple_with_mode(bundle_root, bin_name, triple, 0o755)
    }

    fn write_resolver_fixture_for_triple_with_mode(
        bundle_root: &Path,
        bin_name: &str,
        triple: &str,
        signed_mode: u32,
    ) -> (String, SigningKey) {
        write_resolver_fixture_with_bytes(
            bundle_root,
            bin_name,
            triple,
            signed_mode,
            b"placeholder-binary\n",
        )
    }

    fn write_resolver_fixture_with_bytes(
        bundle_root: &Path,
        bin_name: &str,
        triple: &str,
        signed_mode: u32,
        bin_bytes: &[u8],
    ) -> (String, SigningKey) {
        let ai = bundle_root.join(crate::AI_DIR);
        let bin_dir = ai.join("bin").join(triple);
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join(bin_name);
        std::fs::write(&bin_path, bin_bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(signed_mode))
                .unwrap();
        }

        let cas = lillux::cas::CasStore::new(ai.join("objects"));
        let content_blob_hash = cas.store_blob(bin_bytes).unwrap();
        let signing_key = SigningKey::from_bytes(&[31u8; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&signing_key.verifying_key());
        let item_ref = format!("bin/{triple}/{bin_name}");
        let item_source = serde_json::json!({
            "kind": "item_source",
            "item_ref": item_ref,
            "content_blob_hash": content_blob_hash,
            "integrity": format!("sha256:{content_blob_hash}"),
            "signature_info": null,
            "mode": signed_mode,
        });
        let item_source_hash = cas.store_object(&item_source).unwrap();
        let sidecar_body = lillux::cas::canonical_json(&item_source).unwrap();
        let signed_sidecar =
            lillux::signature::sign_content(&sidecar_body, &signing_key, "#", None);
        std::fs::write(
            bin_path.with_file_name(format!("{bin_name}.item_source.json")),
            signed_sidecar,
        )
        .unwrap();
        let manifest = serde_json::json!({
            "kind": "source_manifest",
            "item_source_hashes": {
                item_ref: item_source_hash
            }
        });
        let manifest_hash = cas.store_object(&manifest).unwrap();

        let ref_path = ai.join("refs").join("bundles").join("manifest");
        std::fs::create_dir_all(ref_path.parent().unwrap()).unwrap();
        let signed_ref = lillux::signature::sign_content(
            &format!(
                "{}\n{manifest_hash}\n",
                crate::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN
            ),
            &signing_key,
            "#",
            None,
        );
        std::fs::write(ref_path, signed_ref).unwrap();

        (fingerprint, signing_key)
    }

    fn write_empty_resolver_fixture(bundle_root: &Path) -> (String, SigningKey) {
        let ai = bundle_root.join(crate::AI_DIR);
        std::fs::create_dir_all(&ai).unwrap();
        let cas = lillux::cas::CasStore::new(ai.join("objects"));
        let signing_key = SigningKey::from_bytes(&[31u8; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&signing_key.verifying_key());
        let manifest = serde_json::json!({
            "kind": "source_manifest",
            "item_source_hashes": {}
        });
        let manifest_hash = cas.store_object(&manifest).unwrap();
        let ref_path = ai.join("refs").join("bundles").join("manifest");
        std::fs::create_dir_all(ref_path.parent().unwrap()).unwrap();
        let signed_ref = lillux::signature::sign_content(
            &format!(
                "{}\n{manifest_hash}\n",
                crate::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN
            ),
            &signing_key,
            "#",
            None,
        );
        std::fs::write(ref_path, signed_ref).unwrap();
        (fingerprint, signing_key)
    }

    fn trusted_key_for<'a>(
        expected_fp: &'a str,
        key: &'a SigningKey,
    ) -> impl Fn(&str) -> Option<lillux::crypto::VerifyingKey> + 'a {
        move |fp| (fp == expected_fp).then(|| key.verifying_key())
    }

    fn trust_store_for(fp: &str, key: &SigningKey) -> TrustStore {
        TrustStore::from_signers(vec![TrustedSigner {
            fingerprint: fp.to_string(),
            verifying_key: key.verifying_key(),
            label: None,
        }])
    }

    fn registry_store(
        key: &SigningKey,
        status: crate::trust::SignerStatus,
        held: &[String],
    ) -> TrustStore {
        use crate::trust::{RetiredHoldings, SignerRecord, SignerRole, SignerScope, SignerSpace};
        let node = SigningKey::from_bytes(&[202; 32]);
        let record = SignerRecord::new(
            &key.verifying_key(),
            "fixture publisher",
            SignerRole::Publisher,
            SignerScope {
                spaces: vec![SignerSpace::Bundle],
                kinds: vec!["*".to_owned()],
                projects: Vec::new(),
            },
            status,
        );
        let fingerprint = record.fingerprint.clone();
        let store = TrustStore::from_registry(node.verifying_key(), vec![record]).unwrap();
        if held.is_empty() {
            store
        } else {
            store.with_retired_holdings(RetiredHoldings::new(
                &fingerprint,
                held.iter().cloned().collect(),
            ))
        }
    }

    fn signed_sidecar_fixture(key: &SigningKey) -> (serde_json::Value, String, String) {
        let item_source = serde_json::json!({"item_ref": "bin/t/demo", "mode": 493});
        let body = lillux::cas::canonical_json(&item_source).unwrap();
        let signed = lillux::signature::sign_content(&body, key, "#", None);
        let content_hash =
            lillux::signature::parse_signature_line(signed.lines().next().unwrap(), "#", None)
                .unwrap()
                .content_hash;
        (item_source, signed, content_hash)
    }

    fn sidecar_verdict(
        item_source: &serde_json::Value,
        signed: &str,
        signers: SignerSource<'_>,
    ) -> Result<String, EngineError> {
        verify_item_source_sidecar_bytes(
            "demo",
            Path::new("demo.item_source.json"),
            "bin/t/demo",
            item_source,
            signed.as_bytes(),
            signers,
        )
    }

    fn trust_code(error: EngineError) -> &'static str {
        match error {
            EngineError::Trust(trust) => trust.code(),
            other => panic!("expected a typed trust refusal, got {other:?}"),
        }
    }

    #[test]
    fn live_sidecar_verifies_an_active_signer() {
        let key = SigningKey::from_bytes(&[41; 32]);
        let (item_source, signed, _) = signed_sidecar_fixture(&key);
        let store = registry_store(&key, crate::trust::SignerStatus::Active, &[]);
        let signer =
            sidecar_verdict(&item_source, &signed, SignerSource::TrustStore(&store)).unwrap();
        assert_eq!(
            signer,
            lillux::signature::compute_fingerprint(&key.verifying_key())
        );
    }

    #[test]
    fn live_sidecar_refuses_a_registry_revoked_signer() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let (item_source, signed, _) = signed_sidecar_fixture(&key);
        let store = registry_store(&key, crate::trust::SignerStatus::Revoked, &[]);
        let error =
            sidecar_verdict(&item_source, &signed, SignerSource::TrustStore(&store)).unwrap_err();
        assert_eq!(trust_code(error), "trust_signer_revoked");
    }

    #[test]
    fn live_sidecar_refuses_retired_signer_content_the_node_did_not_hold() {
        let key = SigningKey::from_bytes(&[43; 32]);
        let (item_source, signed, _) = signed_sidecar_fixture(&key);
        let store = registry_store(&key, crate::trust::SignerStatus::Retired, &["f".repeat(64)]);
        let error =
            sidecar_verdict(&item_source, &signed, SignerSource::TrustStore(&store)).unwrap_err();
        assert_eq!(trust_code(error), "trust_signer_retired_unheld");
    }

    #[test]
    fn live_sidecar_verifies_retired_signer_content_the_node_held() {
        let key = SigningKey::from_bytes(&[44; 32]);
        let (item_source, signed, content_hash) = signed_sidecar_fixture(&key);
        let store = registry_store(&key, crate::trust::SignerStatus::Retired, &[content_hash]);
        sidecar_verdict(&item_source, &signed, SignerSource::TrustStore(&store)).unwrap();
    }

    #[test]
    fn retained_sidecar_form_judges_no_standing() {
        let key = SigningKey::from_bytes(&[45; 32]);
        let (item_source, signed, _) = signed_sidecar_fixture(&key);
        let fingerprint = lillux::signature::compute_fingerprint(&key.verifying_key());
        let lookup = trusted_key_for(&fingerprint, &key);
        sidecar_verdict(&item_source, &signed, SignerSource::Key(&lookup))
            .expect("a historical verifier is not judged for standing");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_payload_acts_refuse_a_revoked_signer_but_reports_still_verify() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture(&bundle, "demo");
        let captured =
            capture_bundle_binary_ref("bin:demo", &bundle, &trust_store_for(&fingerprint, &key))
                .expect("signed executor should be captured");
        let proof = &captured.source_proof;

        let revoked = registry_store(&key, crate::trust::SignerStatus::Revoked, &[]);
        let refusal = refuse_retained_payload_signer_revoked(proof, &revoked).unwrap_err();
        assert_eq!(refusal.code(), "retained_signer_revoked");
        assert_eq!(refusal.standing_code(), "signer_revoked");

        // Only retired, with no holdings at all: retained content still stands.
        let retired = registry_store(&key, crate::trust::SignerStatus::Retired, &[]);
        refuse_retained_payload_signer_revoked(proof, &retired).unwrap();
        let active = registry_store(&key, crate::trust::SignerStatus::Active, &[]);
        refuse_retained_payload_signer_revoked(proof, &active).unwrap();

        // The historical verification that only reports needs no trust store
        // and verifies whatever later happened to the key.
        let identity = BundlePayloadIdentity {
            content_hash: captured.identity.content_hash.clone(),
            manifest_hash: captured.identity.manifest_hash.clone(),
            item_source_hash: captured.identity.item_source_hash.clone(),
            signer_fingerprint: fingerprint.clone(),
            target_triple: captured.identity.target_triple.clone(),
        };
        verify_retained_bundle_payload_proof(proof, &identity, 0o755, &key.verifying_key())
            .expect("retained evidence reports regardless of the signer's later standing");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn captured_executable_is_sealed_against_installed_path_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture(&bundle, "demo");
        let mut captured =
            capture_bundle_binary_ref("bin:demo", &bundle, &trust_store_for(&fingerprint, &key))
                .expect("signed executable should be captured");
        assert!(!captured.source_proof.selected_item_ref.is_empty());
        assert!(!captured.source_proof.signed_manifest_ref.is_empty());
        assert!(!captured.source_proof.signed_sidecar.is_empty());
        assert_eq!(captured.identity.signer_fingerprint, fingerprint);
        let retained_identity = BundlePayloadIdentity {
            content_hash: captured.identity.content_hash.clone(),
            manifest_hash: captured.identity.manifest_hash.clone(),
            item_source_hash: captured.identity.item_source_hash.clone(),
            signer_fingerprint: fingerprint.clone(),
            target_triple: captured.identity.target_triple.clone(),
        };
        verify_retained_bundle_payload_proof(
            &captured.source_proof,
            &retained_identity,
            0o755,
            &key.verifying_key(),
        )
        .unwrap();

        let saved_manifest = captured.source_proof.manifest_object.clone();
        captured.source_proof.manifest_object["oversize"] =
            serde_json::Value::String("x".repeat(MAX_EXECUTOR_MANIFEST_OBJECT_BYTES as usize));
        assert!(
            verify_retained_bundle_payload_proof(
                &captured.source_proof,
                &retained_identity,
                0o755,
                &key.verifying_key(),
            )
            .is_err()
        );
        captured.source_proof.manifest_object = saved_manifest;

        let saved_sidecar = captured.source_proof.signed_sidecar.clone();
        captured.source_proof.signed_sidecar =
            vec![b'x'; MAX_EXECUTOR_ITEM_SOURCE_SIDECAR_BYTES + 1];
        assert!(
            verify_retained_bundle_payload_proof(
                &captured.source_proof,
                &retained_identity,
                0o755,
                &key.verifying_key(),
            )
            .is_err()
        );
        captured.source_proof.signed_sidecar = saved_sidecar;

        std::fs::write(&captured.identity.absolute_path, b"mutated-after-capture\n").unwrap();
        let retained = &captured.handle;
        let (bytes, _) = retained
            .read_regular_file_stable_bounded(b"placeholder-binary\n".len() as u64)
            .unwrap();
        assert_eq!(bytes, b"placeholder-binary\n");

        let seals = unsafe {
            libc::fcntl(
                retained.inherited_descriptor().unwrap() as i32,
                libc::F_GET_SEALS,
            )
        };
        let required =
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        assert_eq!(seals & required, required);
        assert_ne!(retained.file_identity().unwrap().mode() & 0o111, 0);
        captured.source_proof.signed_sidecar.push(b'!');
        assert!(
            verify_retained_bundle_payload_proof(
                &captured.source_proof,
                &retained_identity,
                0o755,
                &key.verifying_key(),
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_member_proof_revalidates_signatures_with_current_key() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture(&bundle, "demo");
        let captured =
            capture_bundle_binary_ref("bin:demo", &bundle, &trust_store_for(&fingerprint, &key))
                .expect("signed Bundle executor should be captured");
        let source = captured.source_proof;
        let proof = ryeos_state::objects::BundleExecutorMemberSourceProofV1 {
            requested_binary_ref: "bin:demo".to_owned(),
            request_origin: ryeos_state::objects::BundleExecutorRequestOriginV1::WrapperBundle {
                wrapper_bundle_name: "fixture".to_owned(),
            },
            selected_bundle: ryeos_state::objects::SelectedBundleIdentityV1 {
                name: "fixture".to_owned(),
                body_digest: "a".repeat(64),
                signer_fingerprint: fingerprint.clone(),
            },
            runtime_selection: ryeos_state::objects::RetainedRuntimeBinarySelectionV1 {
                definition_owner: ryeos_state::objects::RetainedRuntimeDefinitionOwnerV1 {
                    requested_id: "runtime:fixture".to_owned(),
                    canonical_ref: "runtime:fixture".to_owned(),
                    source_space: ryeos_state::objects::RetainedItemSpaceV1::Bundle,
                    trust_class: ryeos_state::objects::RetainedTrustClassV1::TrustedBundle,
                    signer_fingerprint: Some(fingerprint.clone()),
                    content_hash: "b".repeat(64),
                    raw_content_digest: "c".repeat(64),
                },
                definition_owner_chain_index: 1,
                authored_command: "bin:demo".to_owned(),
                expanded_command: "bin:demo".to_owned(),
            },
            selected_item_ref: source.selected_item_ref,
            target_triple: captured.identity.target_triple.clone(),
            item_source_hash: captured.identity.item_source_hash.clone(),
            expected_mode: 0o755,
            signed_executor_manifest_ref: source.signed_manifest_ref,
            executor_manifest_object: source.manifest_object,
            item_source_object: source.item_source_object,
            signed_item_source_sidecar: source.signed_sidecar,
        };

        verify_retained_bundle_executor_member_proof(
            &proof,
            &captured.identity.manifest_hash,
            &fingerprint,
            &captured.identity.content_hash,
            &key.verifying_key(),
        )
        .expect("retained signatures verify under the current authorized key");

        let mut substituted_signature = proof;
        let mut sidecar =
            String::from_utf8(substituted_signature.signed_item_source_sidecar).unwrap();
        let header_end = sidecar.find('\n').unwrap();
        let signer_separator = sidecar[..header_end].rfind(':').unwrap();
        let signature_separator = sidecar[..signer_separator].rfind(':').unwrap();
        let signature_start = signature_separator + 1;
        let replacement = if sidecar.as_bytes()[signature_start] == b'A' {
            b'B'
        } else {
            b'A'
        };
        sidecar.replace_range(
            signature_start..signature_start + 1,
            &(replacement as char).to_string(),
        );
        substituted_signature.signed_item_source_sidecar = sidecar.into_bytes();
        assert!(
            verify_retained_bundle_executor_member_proof(
                &substituted_signature,
                &captured.identity.manifest_hash,
                &fingerprint,
                &captured.identity.content_hash,
                &key.verifying_key(),
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_executor_proof_preserves_nondefault_signed_executable_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture_for_triple_with_mode(
            &bundle,
            "demo",
            env!("RYEOS_ENGINE_HOST_TRIPLE"),
            0o750,
        );
        let captured =
            capture_bundle_binary_ref("bin:demo", &bundle, &trust_store_for(&fingerprint, &key))
                .unwrap();
        let identity = BundlePayloadIdentity {
            content_hash: captured.identity.content_hash,
            manifest_hash: captured.identity.manifest_hash,
            item_source_hash: captured.identity.item_source_hash,
            signer_fingerprint: fingerprint,
            target_triple: captured.identity.target_triple,
        };
        verify_retained_bundle_payload_proof(
            &captured.source_proof,
            &identity,
            0o750,
            &key.verifying_key(),
        )
        .unwrap();
        assert!(
            verify_retained_bundle_payload_proof(
                &captured.source_proof,
                &identity,
                0o755,
                &key.verifying_key(),
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn signed_foreign_guest_payload_is_captured_as_nonexecutable_data() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let host = env!("RYEOS_ENGINE_HOST_TRIPLE");
        let guest = if host == "aarch64-unknown-linux-musl" {
            "x86_64-unknown-linux-musl"
        } else {
            "aarch64-unknown-linux-musl"
        };
        let (fingerprint, key) = write_resolver_fixture_for_triple(&bundle, "owner", guest);
        let trust = trust_store_for(&fingerprint, &key);
        assert!(
            resolve_bundle_binary_ref(
                &format!("bin/{guest}/owner"),
                &bundle,
                trusted_key_for(&fingerprint, &key),
                TrustClass::TrustedBundle
            )
            .is_err()
        );

        let payload = capture_bundle_payload_for_target("bin:owner", guest, &bundle, &trust, 1024)
            .expect("signed guest target must be readable as data");
        assert_eq!(payload.identity.target_triple, guest);
        assert!(lillux::valid_hash(&payload.identity.item_source_hash));
        assert_eq!(
            payload.source_proof.selected_item_ref,
            format!("bin/{guest}/owner")
        );
        assert_eq!(
            lillux::sha256_hex(
                lillux::canonical_json(&payload.source_proof.manifest_object)
                    .unwrap()
                    .as_bytes()
            ),
            payload.identity.manifest_hash
        );
        assert_eq!(
            lillux::sha256_hex(
                lillux::canonical_json(&payload.source_proof.item_source_object)
                    .unwrap()
                    .as_bytes()
            ),
            payload.identity.item_source_hash
        );
        assert!(
            payload
                .source_proof
                .signed_manifest_ref
                .starts_with(b"# ryeos:signed:")
        );
        assert!(
            payload
                .source_proof
                .signed_sidecar
                .starts_with(b"# ryeos:signed:")
        );
        let captured_ref = payload.source_proof.signed_manifest_ref.clone();
        let captured_sidecar = payload.source_proof.signed_sidecar.clone();
        std::fs::write(
            bundle.join(crate::AI_DIR).join("refs/bundles/manifest"),
            b"changed-after-capture",
        )
        .unwrap();
        std::fs::write(
            bundle
                .join(crate::AI_DIR)
                .join("bin")
                .join(guest)
                .join("owner.item_source.json"),
            b"changed-after-capture",
        )
        .unwrap();
        assert_eq!(payload.source_proof.signed_manifest_ref, captured_ref);
        assert_eq!(payload.source_proof.signed_sidecar, captured_sidecar);
        assert_eq!(payload.bytes, b"placeholder-binary\n".len() as u64);
        assert!(payload.authority().require_owned_executable().is_err());
        assert_eq!(
            payload
                .authority()
                .read_regular_file_stable_bounded(1024)
                .unwrap()
                .0,
            b"placeholder-binary\n"
        );
        assert!(capture_bundle_payload_for_target("bin:owner", guest, &bundle, &trust, 1).is_err());
        let installed = bundle
            .join(crate::AI_DIR)
            .join("bin")
            .join(guest)
            .join("owner");
        std::fs::write(&installed, b"mutated bundle bytes\n").unwrap();
        assert_eq!(
            payload
                .authority()
                .read_regular_file_stable_bounded(1024)
                .unwrap()
                .0,
            b"placeholder-binary\n"
        );
        assert!(
            capture_bundle_payload_for_target("bin:owner", guest, &bundle, &trust, 1024,).is_err()
        );
    }

    #[test]
    fn resolver_rejects_oversized_signed_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture(&bundle, "demo");
        let sidecar = bundle
            .join(crate::AI_DIR)
            .join("bin")
            .join(env!("RYEOS_ENGINE_HOST_TRIPLE"))
            .join("demo.item_source.json");
        std::fs::write(sidecar, vec![b'x'; 1024 * 1024 + 1]).unwrap();
        assert!(
            resolve_bundle_binary_ref(
                "bin:demo",
                &bundle,
                trusted_key_for(&fingerprint, &key),
                TrustClass::TrustedBundle,
            )
            .is_err()
        );
    }

    #[test]
    fn executor_cas_object_read_refuses_oversize_before_decode() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(tmp.path().join("objects"));
        let value = serde_json::json!({"large": "x".repeat(4096)});
        let hash = cas.store_object(&value).unwrap();
        assert!(load_executor_cas_object_bounded(&cas, &hash, 1024).is_err());
        assert_eq!(
            load_executor_cas_object_bounded(&cas, &hash, 8192)
                .unwrap()
                .unwrap(),
            value
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn captured_executable_rejects_set_id_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("set-id");
        std::fs::write(&path, b"binary").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let handle = std::fs::File::open(&path).unwrap();
        let error = validate_captured_executable(&handle, &path).unwrap_err();
        assert!(error.to_string().contains("setuid and setgid"));
    }

    #[test]
    fn full_bundle_executor_manifest_verifies_one_to_one_installed_set() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture(&bundle, "demo");

        verify_bundle_executor_manifest(&bundle, &trust_store_for(&fingerprint, &key))
            .expect("complete signed executor chain should verify");

        let triple = env!("RYEOS_ENGINE_HOST_TRIPLE");
        std::fs::write(
            bundle
                .join(crate::AI_DIR)
                .join("bin")
                .join(triple)
                .join("extra"),
            b"not authorized",
        )
        .unwrap();
        let error = verify_bundle_executor_manifest(&bundle, &trust_store_for(&fingerprint, &key))
            .expect_err("an extra on-disk executable must be refused");
        assert!(error.to_string().contains("not authorized"));
    }

    #[test]
    fn signed_empty_executor_manifest_has_a_stable_generation_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_empty_resolver_fixture(&bundle);
        let trust_store = trust_store_for(&fingerprint, &key);

        let admitted = verify_bundle_executor_manifest_identity(&bundle, &trust_store)
            .expect("signed empty executor set should verify")
            .expect("published empty executor set has an identity");
        let reverified = verify_bundle_executor_manifest_ref_identity(&bundle, &trust_store)
            .expect("generation guard should re-verify an empty executor set")
            .expect("signed empty executor set retains its identity");

        assert_eq!(reverified, admitted);
        assert!(!bundle.join(crate::AI_DIR).join("bin").exists());
    }

    #[test]
    fn executor_manifest_ref_reads_are_bounded_and_no_follow() {
        let tmp = tempfile::tempdir().unwrap();
        let oversized = tmp.path().join("oversized");
        let (fingerprint, key) = write_empty_resolver_fixture(&oversized);
        let manifest_ref = oversized
            .join(crate::AI_DIR)
            .join("refs")
            .join("bundles")
            .join("manifest");
        std::fs::write(
            &manifest_ref,
            vec![b'x'; crate::executor_resolution::MAX_EXECUTOR_MANIFEST_REF_BYTES as usize + 1],
        )
        .unwrap();
        let error = verify_bundle_executor_manifest_ref_identity(
            &oversized,
            &trust_store_for(&fingerprint, &key),
        )
        .expect_err("oversized manifest refs must be refused before allocation");
        assert!(error.to_string().contains("bounded executor manifest ref"));

        let full = tmp.path().join("full-oversized");
        let (fingerprint, key) = write_resolver_fixture(&full, "demo");
        let manifest_ref = full
            .join(crate::AI_DIR)
            .join("refs")
            .join("bundles")
            .join("manifest");
        std::fs::write(
            &manifest_ref,
            vec![b'x'; crate::executor_resolution::MAX_EXECUTOR_MANIFEST_REF_BYTES as usize + 1],
        )
        .unwrap();
        let error = verify_bundle_executor_manifest(&full, &trust_store_for(&fingerprint, &key))
            .expect_err("full admission must enforce the same manifest-ref ceiling");
        assert!(error.to_string().contains("bounded executor manifest ref"));

        #[cfg(unix)]
        {
            let symlinked = tmp.path().join("symlinked");
            let (fingerprint, key) = write_empty_resolver_fixture(&symlinked);
            let manifest_ref = symlinked
                .join(crate::AI_DIR)
                .join("refs")
                .join("bundles")
                .join("manifest");
            let outside = tmp.path().join("outside-ref");
            std::fs::rename(&manifest_ref, &outside).unwrap();
            std::os::unix::fs::symlink(&outside, &manifest_ref).unwrap();
            let error = verify_bundle_executor_manifest_ref_identity(
                &symlinked,
                &trust_store_for(&fingerprint, &key),
            )
            .expect_err("manifest-ref symlinks must be refused");
            assert!(error.to_string().contains("must be a regular file"));
        }
    }

    #[test]
    fn admitted_bundle_set_rejects_duplicate_native_executor_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let first = tmp.path().join("first");
        let second = tmp.path().join("second");
        let collision_triple = "future-vendor-platform-abi";
        let (fingerprint, key) =
            write_resolver_fixture_for_triple(&first, "shared-executor", collision_triple);
        write_resolver_fixture_with_bytes(
            &second,
            "shared-executor",
            collision_triple,
            0o755,
            b"different-binary\n",
        );

        let error = verify_bundle_executor_manifests(
            &[first.clone(), second.clone()],
            &trust_store_for(&fingerprint, &key),
        )
        .expect_err("two owners of one target-triple/name identity must be refused");
        let message = error.to_string();
        assert!(message.contains(&format!("bin/{collision_triple}/shared-executor")));
        assert!(message.contains(&first.display().to_string()));
        assert!(message.contains(&second.display().to_string()));
    }

    #[test]
    fn admitted_bundle_set_accepts_byte_identical_shared_executor() {
        let tmp = tempfile::tempdir().unwrap();
        let first = tmp.path().join("first");
        let second = tmp.path().join("second");
        let triple = "future-vendor-platform-abi";
        let (fingerprint, key) =
            write_resolver_fixture_for_triple(&first, "shared-executor", triple);
        write_resolver_fixture_for_triple(&second, "shared-executor", triple);

        verify_bundle_executor_manifests(&[first, second], &trust_store_for(&fingerprint, &key))
            .expect("copies with an identical signed item source have nothing to select between");
    }

    #[cfg(unix)]
    #[test]
    fn admitted_bundle_set_rejects_shared_executor_with_differing_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let first = tmp.path().join("first");
        let second = tmp.path().join("second");
        let triple = "future-vendor-platform-abi";
        let (fingerprint, key) =
            write_resolver_fixture_for_triple_with_mode(&first, "shared-executor", triple, 0o755);
        write_resolver_fixture_for_triple_with_mode(&second, "shared-executor", triple, 0o750);

        let error = verify_bundle_executor_manifests(
            &[first.clone(), second.clone()],
            &trust_store_for(&fingerprint, &key),
        )
        .expect_err("copies differing in signed mode must be refused");
        let message = error.to_string();
        assert!(message.contains(&format!("bin/{triple}/shared-executor")));
        assert!(message.contains("differing signed item sources"));
        assert!(message.contains(&first.display().to_string()));
        assert!(message.contains(&second.display().to_string()));
    }

    #[test]
    fn admitted_bundle_set_allows_same_bare_name_for_different_triples() {
        let tmp = tempfile::tempdir().unwrap();
        let first = tmp.path().join("first");
        let second = tmp.path().join("second");
        let (fingerprint, key) =
            write_resolver_fixture_for_triple(&first, "portable-executor", "target-one");
        write_resolver_fixture_for_triple(&second, "portable-executor", "target-two");

        verify_bundle_executor_manifests(&[first, second], &trust_store_for(&fingerprint, &key))
            .expect("target triple is part of the native executor identity");
    }

    #[cfg(unix)]
    #[test]
    fn full_bundle_executor_manifest_requires_exact_signed_mode() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture(&bundle, "demo");
        let bin_path = bundle
            .join(crate::AI_DIR)
            .join("bin")
            .join(env!("RYEOS_ENGINE_HOST_TRIPLE"))
            .join("demo");
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o750)).unwrap();

        let error = verify_bundle_executor_manifest(&bundle, &trust_store_for(&fingerprint, &key))
            .expect_err("installed mode drift must be refused");
        assert!(error.to_string().contains("does not match signed mode"));
    }

    #[cfg(unix)]
    #[test]
    fn full_bundle_executor_manifest_rejects_ai_root_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let real_bundle = tmp.path().join("real-bundle");
        let (fingerprint, key) = write_resolver_fixture(&real_bundle, "demo");
        let bundle = tmp.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        symlink(real_bundle.join(crate::AI_DIR), bundle.join(crate::AI_DIR)).unwrap();

        let error = verify_bundle_executor_manifest(&bundle, &trust_store_for(&fingerprint, &key))
            .expect_err("an ancestor .ryeos symlink must be refused");
        assert!(error.to_string().contains("control tree contains symlink"));
    }

    #[cfg(unix)]
    #[test]
    fn full_bundle_executor_manifest_rejects_cas_ancestor_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture(&bundle, "demo");
        let objects = bundle.join(crate::AI_DIR).join("objects");
        let external_objects = tmp.path().join("external-objects");
        std::fs::rename(&objects, &external_objects).unwrap();
        symlink(&external_objects, &objects).unwrap();

        let error = verify_bundle_executor_manifest(&bundle, &trust_store_for(&fingerprint, &key))
            .expect_err("a CAS ancestor symlink must be refused");
        assert!(error.to_string().contains("control tree contains symlink"));
    }

    #[cfg(unix)]
    #[test]
    fn full_bundle_executor_manifest_rejects_special_ai_entry() {
        use std::os::unix::ffi::OsStrExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture(&bundle, "demo");
        let fifo_path = bundle.join(crate::AI_DIR).join("unexpected.fifo");
        let fifo = std::ffi::CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let error = verify_bundle_executor_manifest(&bundle, &trust_store_for(&fingerprint, &key))
            .expect_err("special entries in .ryeos must be refused");
        assert!(error.to_string().contains("non-regular entry"));
    }

    #[test]
    fn resolver_rejects_noncanonical_sidecar_timestamp() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fingerprint, key) = write_resolver_fixture(&bundle, "demo");
        let sidecar_path = bundle
            .join(crate::AI_DIR)
            .join("bin")
            .join(env!("RYEOS_ENGINE_HOST_TRIPLE"))
            .join("demo.item_source.json");
        let signed = std::fs::read_to_string(&sidecar_path).unwrap();
        let (signature_line, body) = signed.split_once('\n').unwrap();
        let header = lillux::signature::parse_signature_line(signature_line, "#", None).unwrap();
        let noncanonical = format!(
            "# ryeos:signed:2026-07-14T12:34:56+00:00:{}:{}:{}\n{body}",
            header.content_hash, header.signature_b64, header.signer_fingerprint
        );
        std::fs::write(sidecar_path, noncanonical).unwrap();

        let error = resolve_bundle_binary_ref(
            "bin:demo",
            &bundle,
            trusted_key_for(&fingerprint, &key),
            TrustClass::TrustedBundle,
        )
        .expect_err("alternate timestamp encodings must be refused");
        assert!(matches!(
            error,
            EngineError::BinSidecarInvalid { ref reason, .. }
                if reason.contains("not canonical")
        ));
    }

    fn write_signed_bundle_manifest(
        bundle_root: &Path,
        name: &str,
        provides_kinds: &[&str],
        requires_kinds: &[&str],
        uses_kinds: &[&str],
        key: &SigningKey,
    ) {
        let ai = bundle_root.join(crate::AI_DIR);
        std::fs::create_dir_all(&ai).unwrap();
        let yaml = format!(
            "name: {name}\nversion: \"0.1.0\"\nprovides_kinds:\n{}requires_kinds:\n{}uses_kinds:\n{}\n",
            yaml_list(provides_kinds),
            yaml_list(requires_kinds),
            yaml_list(uses_kinds),
        );
        let signed = lillux::signature::sign_content(&yaml, key, "#", None);
        std::fs::write(ai.join("manifest.yaml"), signed).unwrap();
    }

    fn yaml_list(values: &[&str]) -> String {
        if values.is_empty() {
            "  []\n".to_string()
        } else {
            values
                .iter()
                .map(|value| format!("  - {value}\n"))
                .collect()
        }
    }

    fn roots_for(bundle_roots: &[&Path]) -> ResolutionRoots {
        ResolutionRoots {
            logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            owned_namespaces: Vec::new(),
            ordered: bundle_roots
                .iter()
                .map(|root| {
                    let raw =
                        std::fs::read_to_string(root.join(crate::AI_DIR).join("manifest.yaml"))
                            .unwrap();
                    let body = lillux::signature::strip_signature_lines(&raw);
                    let manifest: serde_yaml::Value = serde_yaml::from_str(&body).unwrap();
                    let name = manifest
                        .get("name")
                        .and_then(serde_yaml::Value::as_str)
                        .unwrap();
                    ResolutionRoot {
                        space: ItemSpace::Bundle,
                        identity: crate::contracts::ItemSourceRoot::Bundle {
                            name: name.to_owned(),
                        },
                        label: format!("bundle:{name}"),
                        ai_root: root.join(crate::AI_DIR),
                        content_root: Some((*root).to_path_buf()),
                    }
                })
                .collect(),
        }
    }

    /// `bin/{triple}/<name>` resolves identically to the canonical
    /// `bin/<host-triple>/<name>` shape, including manifest lookup.
    #[test]
    fn placeholder_triple_resolves_against_host_triple() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fp, key) = write_resolver_fixture(&bundle, "demo");

        let resolved = resolve_bundle_binary_ref(
            "bin/{triple}/demo",
            &bundle,
            trusted_key_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .expect("placeholder triple ref must resolve");

        let triple = env!("RYEOS_ENGINE_HOST_TRIPLE");
        assert!(
            resolved
                .absolute_path
                .ends_with(format!("{}/bin/{triple}/demo", crate::AI_DIR))
        );
        assert_eq!(resolved.signer_fingerprint, fp);
    }

    /// `bin:<name>` and `bin/{triple}/<name>` must agree on the
    /// resolved path so descriptors can pick whichever shape reads
    /// best without changing the verified target.
    #[test]
    fn short_form_and_placeholder_form_resolve_to_same_path() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fp, key) = write_resolver_fixture(&bundle, "demo");

        let short = resolve_bundle_binary_ref(
            "bin:demo",
            &bundle,
            trusted_key_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .expect("short form must resolve");
        let placeholder = resolve_bundle_binary_ref(
            "bin/{triple}/demo",
            &bundle,
            trusted_key_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .expect("placeholder form must resolve");

        assert_eq!(short.absolute_path, placeholder.absolute_path);
        assert_eq!(short.manifest_hash, placeholder.manifest_hash);
    }

    #[test]
    fn qualified_runtime_ref_resolves_target_bundle_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("authoring");
        let target = tmp.path().join("core");
        let (fp, key) = write_resolver_fixture(&target, "ryeos-core-tools");
        write_signed_bundle_manifest(&source, "authoring", &[], &["tool"], &[], &key);
        write_signed_bundle_manifest(&target, "core", &["tool"], &[], &[], &key);
        let roots = roots_for(&[&source, &target]);
        let wrapper = source
            .join(crate::AI_DIR)
            .join("tools/authoring/author-item.yaml");
        std::fs::create_dir_all(wrapper.parent().unwrap()).unwrap();
        std::fs::write(&wrapper, "version: 0.1.0\n").unwrap();

        let resolved = resolve_runtime_binary_command_ref(
            "bin:core/ryeos-core-tools",
            &ItemSourceRoot::Bundle {
                name: "authoring".to_owned(),
            },
            ItemSpace::Bundle,
            &wrapper,
            &roots,
            &trust_store_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .expect("qualified core binary ref should resolve");

        assert!(
            resolved
                .absolute_path
                .starts_with(target.join(crate::AI_DIR).join("bin"))
        );
        assert_eq!(resolved.signer_fingerprint, fp);
    }

    #[test]
    fn qualified_runtime_ref_requires_source_dependency_on_target() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("authoring");
        let target = tmp.path().join("core");
        let (fp, key) = write_resolver_fixture(&target, "ryeos-core-tools");
        write_signed_bundle_manifest(&source, "authoring", &[], &["knowledge"], &[], &key);
        write_signed_bundle_manifest(&target, "core", &["tool"], &[], &[], &key);
        let roots = roots_for(&[&source, &target]);
        let wrapper = source
            .join(crate::AI_DIR)
            .join("tools/authoring/author-item.yaml");

        let err = resolve_runtime_binary_command_ref(
            "bin:core/ryeos-core-tools",
            &ItemSourceRoot::Bundle {
                name: "authoring".to_owned(),
            },
            ItemSpace::Bundle,
            &wrapper,
            &roots,
            &trust_store_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .unwrap_err();

        assert!(matches!(
            err,
            EngineError::QualifiedBinDependencyMissing {
                source_bundle,
                target_bundle,
            } if source_bundle == "authoring" && target_bundle == "core"
        ));
    }

    #[test]
    fn qualified_runtime_ref_rejects_slashy_bundle_or_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("authoring");
        let (fp, key) = write_resolver_fixture(&source, "local");
        write_signed_bundle_manifest(&source, "authoring", &["tool"], &[], &[], &key);
        let roots = roots_for(&[&source]);
        let wrapper = source
            .join(crate::AI_DIR)
            .join("tools/authoring/author-item.yaml");

        let err = resolve_runtime_binary_command_ref(
            "bin:ryeos/core/ryeos-core-tools",
            &ItemSourceRoot::Bundle {
                name: "authoring".to_owned(),
            },
            ItemSpace::Bundle,
            &wrapper,
            &roots,
            &trust_store_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .unwrap_err();

        assert!(
            matches!(err, EngineError::InvalidBinPrefix { ref detail, .. }
                if detail.contains("bin:<bundle>/<binary>")),
            "expected clear qualified ref parse error, got: {err:?}"
        );
    }

    #[test]
    fn qualified_runtime_ref_rejects_duplicate_target_bundle_names() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("authoring");
        let target_a = tmp.path().join("core-a");
        let target_b = tmp.path().join("core-b");
        let (fp, key) = write_resolver_fixture(&target_a, "ryeos-core-tools");
        write_resolver_fixture(&target_b, "ryeos-core-tools");
        write_signed_bundle_manifest(&source, "authoring", &[], &["tool"], &[], &key);
        write_signed_bundle_manifest(&target_a, "core", &["tool"], &[], &[], &key);
        write_signed_bundle_manifest(&target_b, "core", &["tool"], &[], &[], &key);
        let roots = roots_for(&[&source, &target_a, &target_b]);
        let wrapper = source
            .join(crate::AI_DIR)
            .join("tools/authoring/author-item.yaml");

        let err = resolve_runtime_binary_command_ref(
            "bin:core/ryeos-core-tools",
            &ItemSourceRoot::Bundle {
                name: "authoring".to_owned(),
            },
            ItemSpace::Bundle,
            &wrapper,
            &roots,
            &trust_store_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .unwrap_err();

        assert!(matches!(
            err,
            EngineError::QualifiedBinBundleAmbiguous { bundle, roots }
                if bundle == "core" && roots.len() == 2
        ));
    }

    #[test]
    fn unqualified_runtime_ref_resolves_wrapper_local() {
        // Regression guard for the changed hot path: an unqualified `bin:<name>`
        // still resolves in the wrapper item's own bundle.
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("authoring");
        let (fp, key) = write_resolver_fixture(&source, "local-tool");
        write_signed_bundle_manifest(&source, "authoring", &[], &[], &[], &key);
        let roots = roots_for(&[&source]);
        let wrapper = source.join(crate::AI_DIR).join("tools/authoring/w.yaml");
        std::fs::create_dir_all(wrapper.parent().unwrap()).unwrap();
        std::fs::write(&wrapper, "version: 0.1.0\n").unwrap();

        let resolved = resolve_runtime_binary_command_ref(
            "bin:local-tool",
            &ItemSourceRoot::Bundle {
                name: "authoring".to_owned(),
            },
            ItemSpace::Bundle,
            &wrapper,
            &roots,
            &trust_store_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .expect("unqualified ref resolves in the wrapper's own bundle");
        assert!(
            resolved
                .absolute_path
                .starts_with(source.join(crate::AI_DIR).join("bin"))
        );
    }

    #[test]
    fn qualified_runtime_ref_rejects_untrusted_target_manifest() {
        // The target bundle's manifest is signed by a key absent from the trust
        // store, so it is not a trusted candidate — no trusted `core` is found.
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("authoring");
        let target = tmp.path().join("core");
        let (fp, key) = write_resolver_fixture(&target, "ryeos-core-tools");
        write_signed_bundle_manifest(&source, "authoring", &[], &["tool"], &[], &key);
        let rogue = SigningKey::from_bytes(&[7u8; 32]);
        write_signed_bundle_manifest(&target, "core", &["tool"], &[], &[], &rogue);
        let roots = roots_for(&[&source, &target]);
        let wrapper = source
            .join(crate::AI_DIR)
            .join("tools/authoring/author-item.yaml");

        let err = resolve_runtime_binary_command_ref(
            "bin:core/ryeos-core-tools",
            &ItemSourceRoot::Bundle {
                name: "authoring".to_owned(),
            },
            ItemSpace::Bundle,
            &wrapper,
            &roots,
            &trust_store_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .unwrap_err();
        // Not a trusted candidate → not found, and the broken registration is
        // surfaced in the diagnostic rather than looking like a genuine absence.
        match err {
            EngineError::QualifiedBinBundleNotFound {
                bundle, skipped, ..
            } => {
                assert_eq!(bundle, "core");
                assert!(
                    skipped.iter().any(|s| s.contains("not node-trusted")),
                    "expected the skipped invalid manifest to be reported, got: {skipped:?}"
                );
            }
            other => panic!("expected QualifiedBinBundleNotFound, got: {other:?}"),
        }
    }

    #[test]
    fn qualified_ref_tolerates_full_signed_manifest_fields() {
        // A real generated manifest carries the complete current closed shape,
        // including `description` and `runtime_authority`. Qualified resolution
        // must consume that same full verifier rather than a second projection.
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("authoring");
        let target = tmp.path().join("core");
        let (fp, key) = write_resolver_fixture(&target, "ryeos-core-tools");
        write_full_signed_manifest(
            &source,
            "authoring",
            &[],
            &["tool"],
            &key,
            "runtime_authority:\n  item_authoring:\n    - kind: knowledge\n      namespace: runtime-authored/*\n",
        );
        write_full_signed_manifest(
            &target,
            "core",
            &["tool"],
            &[],
            &key,
            "runtime_authority: {}\n",
        );
        let roots = roots_for(&[&source, &target]);
        let wrapper = source
            .join(crate::AI_DIR)
            .join("tools/authoring/author-item.yaml");

        let resolved = resolve_runtime_binary_command_ref(
            "bin:core/ryeos-core-tools",
            &ItemSourceRoot::Bundle {
                name: "authoring".to_owned(),
            },
            ItemSpace::Bundle,
            &wrapper,
            &roots,
            &trust_store_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .expect("full-shape signed manifests must still resolve");
        assert!(
            resolved
                .absolute_path
                .starts_with(target.join(crate::AI_DIR).join("bin"))
        );
    }

    /// Like `write_signed_bundle_manifest` but includes `description` and a
    /// caller-supplied trailing block (e.g. `runtime_authority`), mirroring a
    /// generated `.ryeos/manifest.yaml`.
    fn write_full_signed_manifest(
        bundle_root: &Path,
        name: &str,
        provides_kinds: &[&str],
        requires_kinds: &[&str],
        key: &SigningKey,
        extra_yaml: &str,
    ) {
        let ai = bundle_root.join(crate::AI_DIR);
        std::fs::create_dir_all(&ai).unwrap();
        let yaml = format!(
            "name: {name}\nversion: \"0.1.0\"\ndescription: \"full manifest\"\nprovides_kinds:\n{}requires_kinds:\n{}uses_kinds:\n{}{extra_yaml}",
            yaml_list(provides_kinds),
            yaml_list(requires_kinds),
            yaml_list(&[]),
        );
        let signed = lillux::signature::sign_content(&yaml, key, "#", None);
        std::fs::write(ai.join("manifest.yaml"), signed).unwrap();
    }

    #[test]
    fn unsigned_forged_manifest_with_claimed_trusted_fingerprint_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let (fp, key) = write_resolver_fixture(&bundle, "demo");
        let triple = env!("RYEOS_ENGINE_HOST_TRIPLE");
        let ai = bundle.join(crate::AI_DIR);
        let bin_path = ai.join("bin").join(triple).join("demo");

        let forged_bytes = b"forged-binary\n";
        std::fs::write(&bin_path, forged_bytes).unwrap();
        let forged_hash = lillux::sha256_hex(forged_bytes);
        let forged_item_source = serde_json::json!({
            "kind": "item_source",
            "item_ref": format!("bin/{triple}/demo"),
            "content_blob_hash": forged_hash,
            "integrity": format!("sha256:{forged_hash}"),
            "signature_info": { "fingerprint": fp },
            "mode": 0o755,
        });
        let cas = lillux::cas::CasStore::new(ai.join("objects"));
        let forged_item_source_hash = cas.store_object(&forged_item_source).unwrap();
        let forged_manifest = serde_json::json!({
            "kind": "source_manifest",
            "item_source_hashes": {
                format!("bin/{triple}/demo"): forged_item_source_hash
            }
        });
        let forged_manifest_hash = cas.store_object(&forged_manifest).unwrap();
        std::fs::write(
            ai.join("refs").join("bundles").join("manifest"),
            forged_manifest_hash,
        )
        .unwrap();

        let err = resolve_bundle_binary_ref(
            "bin:demo",
            &bundle,
            trusted_key_for(&fp, &key),
            TrustClass::TrustedBundle,
        )
        .unwrap_err();

        assert!(
            matches!(err, EngineError::BinManifestInvalid { ref reason, .. }
                if reason.contains("signature")),
            "expected signed-manifest-ref rejection, got: {err:?}"
        );
    }

    // ── Phase 1A new tests ─────────────────────────────────────────

    #[test]
    fn short_form_rejects_traversal() {
        let err = resolve_bundle_binary_ref(
            "bin:../demo",
            Path::new("/tmp/bundle"),
            |_| None,
            TrustClass::TrustedBundle,
        )
        .unwrap_err();
        // `..` contains no `/` in the `bin:../demo` name (`../demo` does
        // contain `/` though), so the rejection depends on order: the
        // slash check fires first. Either slash or path traversal is fine.
        assert!(
            matches!(err, EngineError::InvalidBinPrefix { ref detail, .. }
                if detail.contains("path traversal") || detail.contains("slashes")),
            "expected path traversal or slash rejection, got: {err:?}"
        );
    }

    #[test]
    fn short_form_rejects_slash() {
        let err = resolve_bundle_binary_ref(
            "bin:subdir/demo",
            Path::new("/tmp/bundle"),
            |_| None,
            TrustClass::TrustedBundle,
        )
        .unwrap_err();
        assert!(
            matches!(err, EngineError::InvalidBinPrefix { ref detail, .. } if detail.contains("slashes")),
            "expected slash rejection, got: {err:?}"
        );
    }

    #[test]
    fn path_form_rejects_empty_name() {
        let triple = env!("RYEOS_ENGINE_HOST_TRIPLE");
        let err = resolve_bundle_binary_ref(
            &format!("bin/{triple}/"),
            Path::new("/tmp/bundle"),
            |_| None,
            TrustClass::TrustedBundle,
        )
        .unwrap_err();
        // splitn(4, '/') on "bin/x86_64-unknown-linux-gnu/" gives
        // ["bin", "x86_64...", ""], so name is empty.
        assert!(
            matches!(err, EngineError::InvalidBinPrefix { ref detail, .. } if detail.contains("no binary name")),
            "expected empty name rejection, got: {err:?}"
        );
    }

    #[test]
    fn symlink_escaping_bundle_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let triple = env!("RYEOS_ENGINE_HOST_TRIPLE");
        let bin_dir = bundle.join(crate::AI_DIR).join("bin").join(triple);
        std::fs::create_dir_all(&bin_dir).unwrap();

        // Place the real binary outside the bundle.
        let outside = tmp.path().join("outside-binary");
        std::fs::write(&outside, b"evil").unwrap();

        // Create a symlink inside the bin dir pointing outside.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&outside, bin_dir.join("escaped")).unwrap();
        }

        let err =
            resolve_bundle_binary_ref("bin:escaped", &bundle, |_| None, TrustClass::TrustedBundle)
                .unwrap_err();

        // The symlink resolves outside the bundle bin dir.
        // Either BinOutsideBundle or BinNotRegularFile is acceptable
        // depending on whether the outside target is a regular file.
        // Since the outside file IS a regular file, we expect
        // BinOutsideBundle.
        assert!(
            matches!(err, EngineError::BinOutsideBundle { .. }),
            "expected BinOutsideBundle for symlink escaping bundle, got: {err:?}"
        );
    }

    #[test]
    fn non_regular_file_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let triple = env!("RYEOS_ENGINE_HOST_TRIPLE");
        let bin_dir = bundle.join(crate::AI_DIR).join("bin").join(triple);
        std::fs::create_dir_all(&bin_dir).unwrap();

        // Create a directory where a binary would go.
        let dir_path = bin_dir.join("not-a-file");
        std::fs::create_dir(&dir_path).unwrap();

        let err = resolve_bundle_binary_ref(
            "bin:not-a-file",
            &bundle,
            |_| None,
            TrustClass::TrustedBundle,
        )
        .unwrap_err();

        // A directory is not a regular file.
        assert!(
            matches!(err, EngineError::BinNotRegularFile { .. })
                || matches!(err, EngineError::BinNotFound { .. }),
            "expected BinNotRegularFile or BinNotFound for directory, got: {err:?}"
        );
    }
}
