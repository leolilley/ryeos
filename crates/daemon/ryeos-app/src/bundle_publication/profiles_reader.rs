//! A consumer reads a release's shipped init profiles before it fetches any
//! of its bundles.
//!
//! The read starts at the catalog head, takes the set channel and the
//! `node-profiles` member's generation through single-object reads, and
//! checks every hash and every publisher attestation on the way with the
//! same trust checks a full update makes. It stops short of the whole-set
//! release proof (builds, qualification, materialization): that proof needs
//! every bundle's content, and the update that follows runs it. Nothing this
//! read returns is persisted or signed.

use super::consumer::{
    CatalogPosition, ConsumerPublicationPolicy, generation_target_fits_set, read_attestation,
    read_exact, resolve_set_channel, verify_publisher_attestation,
};
use super::node_profiles_member::{NODE_PROFILES_BUNDLE, require_node_profiles_member};
use super::{PublicationBlobReader, PublicationObjectReader, PublicationTransportError};
use crate::handler_error::HandlerError;
use anyhow::Context as _;
use ryeos_bundle_publication_contract::{
    BUNDLE_GENERATION_RELEASE_CLAIM, BUNDLE_SET_RELEASE_CLAIM, BundleGeneration, BundleSet,
};
use ryeos_state::objects::ExternalContentManifestObject;
use std::collections::BTreeMap;

/// Where the member keeps the signed profile files.
const PROFILES_DIRECTORY: &str = "profiles/";

/// The most bytes a profile file may hold: the bound init reads a profile
/// under, so a release's profile is read under the same one.
const PROFILE_FILE_MAX_BYTES: u64 = ryeos_node_runtime::node_document::MAX_ITEM_BYTES;

/// Why the member could not be read. The three are different answers to a
/// caller: a remote that could not be reached is retried, a release that
/// names no member is refused with its code, and a chain that does not
/// verify is not trusted.
#[derive(Debug)]
pub enum ProfilesReadError {
    /// A read could not be fetched. Nothing is known about the release.
    Transport(anyhow::Error),
    /// The set was read and verified and lists no `node-profiles` member.
    MemberMissing(HandlerError),
    /// Something fetched did not verify: a signature, a hash, a name or a
    /// shape.
    Unverified(anyhow::Error),
}

impl std::fmt::Display for ProfilesReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "{error:#}"),
            Self::MemberMissing(error) => write!(f, "{error:?}"),
            Self::Unverified(error) => write!(f, "{error:#}"),
        }
    }
}

impl std::error::Error for ProfilesReadError {}

fn classify(error: anyhow::Error) -> ProfilesReadError {
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<PublicationTransportError>().is_some())
    {
        ProfilesReadError::Transport(error)
    } else {
        ProfilesReadError::Unverified(error)
    }
}

/// The signed profile files of one release, by profile name, as published:
/// each is the raw signed text. The caller verifies each file's own signature
/// and parses it.
#[derive(Debug)]
pub struct ReleaseProfileFiles {
    pub set_name: String,
    pub generation_hash: String,
    pub files: BTreeMap<String, String>,
}

/// Read the `node-profiles` member of the set on `channel`.
#[allow(clippy::too_many_arguments)]
pub fn read_release_profile_files(
    publication_attestation_hash: &str,
    catalog_namespace: &str,
    set_name: &str,
    channel: &str,
    high_water: Option<&CatalogPosition>,
    objects: &impl PublicationObjectReader,
    blobs: &impl PublicationBlobReader,
    policy: &(impl ConsumerPublicationPolicy + ?Sized),
) -> Result<ReleaseProfileFiles, ProfilesReadError> {
    let resolution = resolve_set_channel(
        publication_attestation_hash,
        catalog_namespace,
        set_name,
        channel,
        high_water,
        objects,
        policy,
    )
    .map_err(classify)?;
    let coordinate = resolution.coordinate;

    let set_attestation =
        read_attestation(objects, &coordinate.set_attestation_hash).map_err(classify)?;
    verify_publisher_attestation(policy, &set_attestation, BUNDLE_SET_RELEASE_CLAIM)
        .map_err(classify)?;
    let set = BundleSet::from_current_value(
        &read_exact(objects, &set_attestation.subject_hash).map_err(classify)?,
    )
    .map_err(classify)?;
    set.validate().map_err(classify)?;

    require_node_profiles_member(&set).map_err(ProfilesReadError::MemberMissing)?;
    let entry = set
        .entries
        .iter()
        .find(|entry| entry.bundle_name == NODE_PROFILES_BUNDLE)
        .ok_or_else(|| classify(anyhow::anyhow!("the set lost its profiles member")))?;

    let attestation =
        read_attestation(objects, &entry.publisher_attestation_hash).map_err(classify)?;
    verify_publisher_attestation(policy, &attestation, BUNDLE_GENERATION_RELEASE_CLAIM)
        .map_err(classify)?;
    if attestation.issuer != set_attestation.issuer {
        return Err(classify(anyhow::anyhow!(
            "profiles generation and curated set publishers disagree"
        )));
    }
    if attestation.subject_hash != entry.generation_hash {
        return Err(classify(anyhow::anyhow!(
            "profiles generation attestation subjects a different generation"
        )));
    }
    let generation = BundleGeneration::from_current_value(
        &read_exact(objects, &entry.generation_hash).map_err(classify)?,
    )
    .map_err(classify)?;
    generation.validate().map_err(classify)?;
    if generation.bundle_name != entry.bundle_name
        || !generation_target_fits_set(&generation.target, &set.target)
        || generation.substrate_protocol != set.substrate_protocol
    {
        return Err(classify(anyhow::anyhow!(
            "profiles set entry and generation identity disagree"
        )));
    }

    let manifest = ExternalContentManifestObject::from_value(
        &read_exact(objects, &generation.content_manifest_hash).map_err(classify)?,
    )
    .context("profiles content manifest is invalid")
    .map_err(classify)?;
    super::tree::validate_native_bundle_tree(&manifest)
        .context("profiles member is not a native bundle tree")
        .map_err(classify)?;
    let mut files = BTreeMap::new();
    for item in &manifest.entries {
        let Some(name) = item
            .path
            .strip_prefix(PROFILES_DIRECTORY)
            .and_then(|rest| rest.strip_suffix(".yaml"))
            .filter(|name| !name.contains('/'))
        else {
            continue;
        };
        let blob_hash = item
            .blob_hash
            .as_deref()
            .ok_or_else(|| classify(anyhow::anyhow!("profile `{name}` names no content blob")))?;
        if item.size.is_some_and(|size| size > PROFILE_FILE_MAX_BYTES) {
            return Err(classify(anyhow::anyhow!(
                "profile `{name}` is larger than a profile may be"
            )));
        }
        let bytes = blobs
            .get_blob(blob_hash)
            .map_err(classify)?
            .ok_or_else(|| classify(anyhow::anyhow!("profile `{name}` blob is absent")))?;
        if lillux::cas::sha256_hex(&bytes) != blob_hash {
            return Err(classify(anyhow::anyhow!(
                "profile `{name}` content disagrees with its manifest hash"
            )));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| classify(anyhow::anyhow!("profile `{name}` is not UTF-8")))?;
        files.insert(name.to_owned(), text);
    }
    if files.is_empty() {
        return Err(classify(anyhow::anyhow!(
            "the profiles member carries no profile file"
        )));
    }
    Ok(ReleaseProfileFiles {
        set_name: set.set_name,
        generation_hash: entry.generation_hash.clone(),
        files,
    })
}
