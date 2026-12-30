//! Read a release's shipped init profiles from a remote catalog before any
//! bundle is fetched.
//!
//! The verification is `ryeos_app::bundle_publication::profiles_reader`. This
//! module supplies what it reads through: single-object and single-blob reads
//! under the catalog's read root, fetched on demand. The verification is
//! synchronous, so a read that is not yet held stops it with the hash it
//! needs, the hash is fetched, and the verification runs again; a release
//! names a dozen records, so this is a dozen small requests and never a
//! closure request. Nothing read here is stored.

use super::client::RemoteClient;
use crate::objects_read_scope::ReadRoot;
use anyhow::Context as _;
use ryeos_app::bundle_publication::consumer::{CatalogPosition, ConsumerPublicationPolicy};
use ryeos_app::bundle_publication::profiles_reader::{
    ProfilesReadError, ReleaseProfileFiles, read_release_profile_files,
};
use ryeos_app::bundle_publication::{
    PublicationBlobReader, PublicationObjectReader, PublicationTransportError,
};
use ryeos_engine::contracts::{SignatureEnvelope, TrustClass};
use ryeos_engine::trust::TrustStore;
use serde_json::Value;
use std::collections::BTreeMap;

/// More fetches than a release's chain needs: a catalog publication, its
/// snapshot, the set and its attestation, the member's attestation, record and
/// manifest, and a file or two per profile.
const MAX_FETCH_ROUNDS: usize = 128;

/// What one shipped profile says about a node's policy sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseProfile {
    pub exact_bundles: Vec<String>,
    /// Every policy section the profile names, with whether a node may do
    /// without it.
    pub sections: BTreeMap<String, SectionNeed>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionNeed {
    Required,
    Optional,
}

/// A release's shipped profiles by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseProfiles {
    pub set_name: String,
    pub generation_hash: String,
    pub profiles: BTreeMap<String, ReleaseProfile>,
}

/// The hash a verification step needs and does not hold yet.
#[derive(Debug)]
struct NeedHash {
    hash: String,
    blob: bool,
}

impl std::fmt::Display for NeedHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} is not fetched yet",
            if self.blob { "blob" } else { "object" },
            self.hash
        )
    }
}

impl std::error::Error for NeedHash {}

#[derive(Default)]
struct HeldReads {
    objects: BTreeMap<String, Value>,
    blobs: BTreeMap<String, Vec<u8>>,
    /// Hashes the remote answered `missing` for. The remote was reached and
    /// has no such record, so the verification sees it absent.
    absent: std::collections::BTreeSet<String>,
}

impl PublicationObjectReader for HeldReads {
    fn get_object(&self, hash: &str) -> anyhow::Result<Option<Value>> {
        match self.objects.get(hash) {
            Some(value) => Ok(Some(value.clone())),
            None if self.absent.contains(hash) => Ok(None),
            None => Err(anyhow::Error::new(NeedHash {
                hash: hash.to_owned(),
                blob: false,
            })),
        }
    }
}

impl PublicationBlobReader for HeldReads {
    fn get_blob(&self, hash: &str) -> anyhow::Result<Option<Vec<u8>>> {
        match self.blobs.get(hash) {
            Some(bytes) => Ok(Some(bytes.clone())),
            None if self.absent.contains(hash) => Ok(None),
            None => Err(anyhow::Error::new(NeedHash {
                hash: hash.to_owned(),
                blob: true,
            })),
        }
    }
}

fn needed(error: &ProfilesReadError) -> Option<&NeedHash> {
    let inner = match error {
        ProfilesReadError::Unverified(error) | ProfilesReadError::Transport(error) => error,
        ProfilesReadError::MemberMissing(_) => return None,
    };
    inner
        .chain()
        .find_map(|cause| cause.downcast_ref::<NeedHash>())
}

/// Read and verify the `node-profiles` member of the set on `channel`, as the
/// catalog's current head names it, and parse its profiles. `trust` is the
/// node's own trust store: each profile file must carry a trusted signature,
/// as init requires of a profile it reads from disk.
#[allow(clippy::too_many_arguments)]
pub async fn read_release_profiles(
    client: &RemoteClient,
    catalog_namespace: &str,
    set_name: &str,
    channel: &str,
    publication_attestation_hash: &str,
    high_water: Option<&CatalogPosition>,
    policy: &(impl ConsumerPublicationPolicy + ?Sized),
    trust: &TrustStore,
) -> Result<ReleaseProfiles, ProfilesReadError> {
    let root = ReadRoot::CatalogPublication {
        catalog_namespace: catalog_namespace.to_owned(),
    };
    let mut held = HeldReads::default();
    let files = 'rounds: {
        for _ in 0..MAX_FETCH_ROUNDS {
            let outcome = read_release_profile_files(
                publication_attestation_hash,
                catalog_namespace,
                set_name,
                channel,
                high_water,
                &held,
                &held,
                policy,
            );
            let error = match outcome {
                Ok(files) => break 'rounds files,
                Err(error) => error,
            };
            let Some(need) = needed(&error) else {
                return Err(error);
            };
            fetch_one(client, &root, need, &mut held)
                .await
                .map_err(|error| ProfilesReadError::Transport(error))?;
        }
        return Err(ProfilesReadError::Unverified(anyhow::anyhow!(
            "the release's profile chain needed more reads than any release's does"
        )));
    };
    parse_profiles(files, trust).map_err(ProfilesReadError::Unverified)
}

/// One `objects/get` for the hash a step lacks. A request that fails is a
/// transport error. A remote that answers but does not hold the hash
/// (`missing`) is recorded as absent, and the verification then refuses the
/// release as unverified: the remote was reached, so this is not a retry.
async fn fetch_one(
    client: &RemoteClient,
    root: &ReadRoot,
    need: &NeedHash,
    held: &mut HeldReads,
) -> anyhow::Result<()> {
    let (objects, blobs) = if need.blob {
        (Vec::new(), vec![need.hash.clone()])
    } else {
        (vec![need.hash.clone()], Vec::new())
    };
    let response = client
        .objects_get(root, &objects, &blobs)
        .await
        .map_err(|error| anyhow::Error::new(PublicationTransportError(format!("{error:#}"))))?;
    if need.blob {
        match response.find_blob(&need.hash) {
            Some(bytes) => {
                held.blobs.insert(need.hash.clone(), bytes);
            }
            None => {
                held.absent.insert(need.hash.clone());
            }
        }
    } else {
        match response.find_object(&need.hash) {
            Some(value) => {
                held.objects.insert(need.hash.clone(), value);
            }
            None => {
                held.absent.insert(need.hash.clone());
            }
        }
    }
    Ok(())
}

fn parse_profiles(
    files: ReleaseProfileFiles,
    trust: &TrustStore,
) -> anyhow::Result<ReleaseProfiles> {
    let envelope = SignatureEnvelope {
        prefix: "#".into(),
        suffix: None,
        after_shebang: false,
    };
    let mut profiles = BTreeMap::new();
    for (name, text) in &files.files {
        let header = ryeos_engine::item_resolution::parse_signature_header(text, &envelope)
            .with_context(|| format!("profile `{name}` has no valid signature"))?;
        let (class, _) = ryeos_engine::trust::verify_item_signature(
            text,
            &header,
            &envelope,
            trust,
            &ryeos_engine::trust::SignerContext::bundle("init_seed"),
        )
        .with_context(|| format!("verify the signature of profile `{name}`"))?;
        if class != TrustClass::Trusted {
            anyhow::bail!("profile `{name}` is not signed by a trusted key ({class:?})");
        }
        let parsed: ryeos_node_runtime::node_policy::generation::NodeInitProfile =
            serde_yaml::from_str(&lillux::signature::strip_signature_lines(text))
                .with_context(|| format!("parse profile `{name}`"))?;
        let optional: std::collections::BTreeSet<&str> = parsed
            .optional_sections()
            .iter()
            .map(String::as_str)
            .collect();
        let sections = parsed
            .policies()
            .keys()
            .map(|section| {
                let need = if optional.contains(section.as_str()) {
                    SectionNeed::Optional
                } else {
                    SectionNeed::Required
                };
                (section.clone(), need)
            })
            .collect();
        profiles.insert(
            name.clone(),
            ReleaseProfile {
                exact_bundles: parsed.exact_bundles().to_vec(),
                sections,
            },
        );
    }
    Ok(ReleaseProfiles {
        set_name: files.set_name,
        generation_hash: files.generation_hash,
        profiles,
    })
}
