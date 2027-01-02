//! Operator-side `ryeos init` (Model B) — bootstraps operator config, node space,
//! pins the official publisher key into the operator's trust store, discovers
//! bundles from a source directory, installs them under
//! `<app_root>/.ryeos/bundles/`, and writes signed registration records
//! at `<app_root>/.ryeos/node/bundles/<name>.yaml`.
//!
//! # Bundle discovery
//!
//! `--source` points to a directory containing bundle subdirectories.
//! Each immediate child directory that contains a `.ryeos/` subdirectory
//! is recognized as a bundle. The bundle name is the directory name.
//!
//! Source layout (e.g. `/usr/share/ryeos`):
//! ```text
//! .ryeos/
//!   PUBLISHER_TRUST.toml
//!   node/init/profiles/<profile>.yaml
//! core/
//!   .ryeos/
//!     handlers/ parsers/ services/ tools/ config/ knowledge/
//!     node/engine/kinds/ node/commands/ node/routes/
//!     bin/<triple>/
//!     PUBLISHER_TRUST.toml
//! standard/
//!   .ryeos/
//!     ...same shape...
//! ```
//!
//! After init, installed at `<app_root>/.ryeos/bundles/`:
//! ```text
//! core/.ryeos/...      ← copied from source/core/
//! standard/.ryeos/...  ← copied from source/standard/
//! ```
//!
//! Each bundle selected by the signed initialization profile is copied as-is.
//! A source root may publish several bundle-set profiles; unselected sibling
//! bundles are inert. Source bundles are expected to contain only bundle
//! content (handlers, parsers, kinds, tools, config, knowledge, binaries).
//! Runtime-only state directories
//! (`state/objects/`, `state/refs/`, `node/identity/`, `node/vault/`,
//! `node/bundles/`) are never present in source bundles and are not
//! created by init — they belong to the app-root runtime layout.
//!
//! Directories that are NOT immediate children of `--source`, or that
//! lack a `.ryeos/` subdirectory, are silently skipped. Hidden directories
//! (starting with `.`) are also skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use ryeos_engine::contracts::{SignatureEnvelope, TrustClass};
use ryeos_engine::trust::{TrustStore, compute_fingerprint};
use ryeos_node_runtime::startup_refusal::StartupRefused;

pub mod acting_operator_key;
mod bundle_install;
mod bundle_judge;
mod completion_chain;
mod derived_views;
pub mod first_holder_top_up;
pub mod genesis;
mod policy_conflict;
mod policy_profile_identity;
mod profile_defaults;
mod registration_repoint;
mod rollback;
pub(crate) mod root_judgement;
mod second_holder_off_volume;
pub mod update_completion;
pub mod update_proof;

pub use completion_chain::ChainCompletionPublisher;
#[cfg(feature = "test-support")]
pub use completion_chain::{
    write_test_fixture_aged_out_receipts, write_test_fixture_update_successor,
};
pub use profile_defaults::{
    ProfilePlanFacts, profile_host_class, profile_host_setup_rules, profile_plan_facts,
};

#[cfg(test)]
pub(crate) use crate::bundle_install::replace::copy_dir_recursive;
use bundle_install::{bundle_registration_value, verify_bundle_structure};
use derived_views::materialize_node_derived_views;
pub use policy_profile_identity::{
    POLICY_PROFILE_IDENTITY_SCHEMA_VERSION, PolicyProfileIdentity, load_policy_profile_identity,
    policy_profile_identity_path, profile_file_digest, write_policy_profile_identity,
};

/// SHA-256 fingerprint of the official publisher Ed25519 public key.
///
/// This is the long-lived release key under which all official `core` and
/// `standard` bundles are signed in the public registry. Hardcoded here
/// so `ryeos init` can pin it without trusting any on-disk source. Rotation
/// is rare and requires a coordinated release of a new `ryeos` binary.
///
/// For local development, bundles are signed with the dev publisher key
/// (`.dev-keys/PUBLISHER_DEV.pem`), and `--trust-file` is used to pin it.
pub const OFFICIAL_PUBLISHER_FP: &str =
    "c9d7301fba468b669d91a6000e9b6a4158c0e615dea4fe1f99906b8c9214bc28";

/// Raw 32-byte Ed25519 public key for the official publisher.
///
/// Encoded inline so `ryeos init` does NOT need to read any bundle file to
/// pin trust. The fingerprint over these bytes MUST equal
/// [`OFFICIAL_PUBLISHER_FP`] — verified at init time.
pub const OFFICIAL_PUBLISHER_PUBKEY: [u8; 32] = [
    0xe7, 0x68, 0x9b, 0x49, 0x7f, 0xd5, 0x92, 0x57, 0x10, 0x2b, 0x97, 0x86, 0x68, 0x2d, 0x74, 0x10,
    0xb4, 0x35, 0xf2, 0x1b, 0x16, 0x81, 0x44, 0x2d, 0x3b, 0xfb, 0x4a, 0xcd, 0xe6, 0x25, 0x36, 0x03,
];

#[derive(Debug)]
pub struct InitOptions {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    /// Contains operator config, mutable node state, and installed bundle
    /// content — there is no separate user-space tier.
    pub app_root: PathBuf,
    /// Optional explicit TCP endpoint for the node's create-once bootstrap
    /// configuration.
    pub bind: Option<SocketAddr>,
    /// Optional explicit local lifecycle endpoint for the same configuration.
    pub uds_path: Option<PathBuf>,
    /// Source directory containing one or more bundle subdirectories.
    /// Each immediate child that contains a `.ryeos/` directory is a bundle;
    /// the bundle name is its directory name.
    ///
    /// Examples:
    ///   - `/usr/share/ryeos` (packaged install)
    ///   - `bundles` (dev tree)
    ///   - `/opt/ryeos` (docker)
    pub source_dir: PathBuf,
    /// Additional PUBLISHER_TRUST.toml files to pin before verifying bundles.
    /// Each file contains `public_key`, `fingerprint`, and `owner` fields.
    pub trust_files: Vec<PathBuf>,
    /// Optional publisher-signed node bootstrap profile selected explicitly
    /// from `<source>/.ryeos/node/init/profiles/<name>.yaml`. A profile selects
    /// an exact bundle inventory and the first complete node-policy
    /// generation. It is create-once and never becomes live policy authority.
    pub node_profile: Option<String>,
    /// Host class the deployment declares this node runs on, named
    /// explicitly with the profile. It selects which of the profile's
    /// declared floors and isolation lanes the node's policy carries, and is
    /// bound into the substrate identity. Never inferred from what the host
    /// proves; a class the profile does not declare is refused.
    pub host_class: Option<String>,
    /// Deployment-authorized identity of the immutable substrate carrying this
    /// node. Required for a fresh initialization; an existing node reloads and
    /// verifies the record and refuses contradictory replacement input.
    pub substrate_identity: Option<SubstrateIdentity>,
    /// Explicitly replace one existing complete policy generation from the
    /// selected trusted profile as part of this same stopped-node init
    /// transaction. This is never inferred from a mismatch.
    pub replace_node_policy_generation: bool,
    /// Which sections a replacement keeps from the installed generation or
    /// takes from the profile, beyond those the operator record carries.
    /// Meaningful only with `replace_node_policy_generation`.
    pub policy_carry: ryeos_node_runtime::node_policy::generation::PolicyCarryChoices,
    /// Authorize the offered substrate identity to replace the recorded one
    /// when only the image digest differs. Valid only together with
    /// `replace_node_policy_generation` and the confirmation below; never
    /// inferred from a mismatch.
    pub replace_substrate_identity: bool,
    /// Required acknowledgement for `replace_substrate_identity`.
    pub confirm_substrate_identity_replacement: bool,
    /// Installed bindings (`<section>/<id>`) this initialization may leave
    /// pinning artifacts its bundle replacement removes. A replacement that
    /// strands any other binding is refused before anything changes; naming
    /// a binding it does not strand is refused too. Named bindings stay
    /// installed and fail `ryeos node doctor` until recomposed.
    pub invalidate_bindings: Vec<ryeos_app::node_config::coherence::BindingRef>,
    /// Skip preflight verification of source bundles (trust + signatures).
    /// Used in dev/test when source bundles are not yet signed and populated.
    /// DO NOT expose this as a CLI flag — production installs always verify.
    pub skip_preflight: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitOperatorProfile {
    pub display_name: Option<String>,
    pub identity_statement: Option<String>,
}

pub struct InitOperatorCeremony {
    pub profile: InitOperatorProfile,
    pub entropy_contribution: Option<Zeroizing<Vec<u8>>>,
    /// An operator key the operator already holds, read from outside the app
    /// root (`ryeos init --operator-key`). It signs this ceremony's records
    /// and is dropped with the ceremony; it is never written into the app
    /// root.
    pub supplied_key: Option<SuppliedOperatorKey>,
    /// More identities the genesis names as holders, each by a public key
    /// and the custody stated for it (`ryeos init --holder`).
    pub holders: Vec<genesis::GenesisHolderKey>,
    /// The name the node takes in its signed public identity
    /// (`ryeos init --node-name`), chosen by the person who runs it. Read
    /// only by a first initialization: a node that has a public identity
    /// already is renamed with `ryeos node rename`. Public to anyone who can
    /// reach the node, and never a default taken from the host or the user.
    pub node_name: Option<String>,
    /// The digest of the list of capabilities an init over a set-up node
    /// would add to the first holder's grant, as an earlier init showed it
    /// (`--confirm-first-holder-scope-additions`). Nothing is added without
    /// it.
    pub confirm_first_holder_scope_additions: Option<String>,
}

/// An operator key read from a path outside the app root. The key material
/// lives only in this value, which zeroizes it when dropped.
pub struct SuppliedOperatorKey {
    key: Ed25519SigningKey,
    custody: Option<ryeos_node_runtime::condition::KeyCustody>,
}

impl SuppliedOperatorKey {
    /// Read the key at `path`: an absolute path to a regular, owner-only
    /// (0600) file that is not inside `app_root`.
    pub fn read(path: &Path, app_root: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "operator_key_path_invalid: --operator-key must be an absolute path"
        );
        let real = fs::canonicalize(path)
            .with_context(|| format!("operator_key_path_invalid: resolve {}", path.display()))?;
        if let Ok(root) = fs::canonicalize(app_root) {
            ensure!(
                !real.starts_with(&root),
                "operator_key_inside_app_root: the supplied operator key {} is inside the app root {}; \
                 a supplied key is held off the node",
                path.display(),
                root.display()
            );
        }
        ensure!(
            lillux::regular_file_is_owner_only(path).with_context(|| format!(
                "operator_key_path_invalid: inspect {}",
                path.display()
            ))?,
            "operator_key_path_invalid: {} is readable by its group or others; make it mode 0600",
            path.display()
        );
        let pem = Zeroizing::new(String::from_utf8(
            lillux::read_regular_file_bounded_no_follow(path, 32 * 1024)
                .with_context(|| format!("read the supplied operator key {}", path.display()))?,
        )?);
        let key = Ed25519SigningKey::from_pkcs8_pem(pem.as_str())
            .with_context(|| format!("parse the supplied operator key {}", path.display()))?;
        Ok(Self { key, custody: None })
    }

    /// Where the operator says this key is held (`ryeos init
    /// --operator-custody`). The node's genesis records it as stated; an
    /// initialization with a supplied key and no stated custody is refused.
    pub fn with_custody(mut self, custody: ryeos_node_runtime::condition::KeyCustody) -> Self {
        self.custody = Some(custody);
        self
    }

    pub fn fingerprint(&self) -> String {
        compute_fingerprint(&self.key.public_key())
    }
}

impl std::fmt::Debug for SuppliedOperatorKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SuppliedOperatorKey")
            .field("fingerprint", &self.fingerprint())
            .field("custody", &self.custody)
            .finish()
    }
}

impl std::fmt::Debug for InitOperatorCeremony {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InitOperatorCeremony")
            .field("profile", &self.profile)
            .field("entropy_contribution", &"[REDACTED]")
            .field("supplied_key", &self.supplied_key)
            .field("holders", &self.holders)
            .field("node_name", &self.node_name)
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct InitReport {
    pub app_root: PathBuf,
    pub user_key_fingerprint: String,
    /// Where the operator key lives: `created` on this node's volume by this
    /// or an earlier init, or `supplied` and held off the node.
    pub operator_key: &'static str,
    pub node_key_fingerprint: String,
    /// Fingerprint of the authoring key the daemon signs runtime-authored
    /// items with.
    pub authoring_key_fingerprint: String,
    pub official_publisher_pinned: String,
    /// SHA-256 fingerprint of the X25519 vault public key. Surfaced
    /// so operators can sanity-check that subsequent vault writes are
    /// being sealed to the right key (and so audit logs can pin it).
    pub vault_pubkey_fingerprint: String,
    /// Names of bundles discovered and installed from `source_dir`.
    pub bundles_installed: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_class: Option<String>,
    pub substrate_identity: SubstrateIdentity,
    /// The image digests this initialization moved the substrate identity
    /// between; present only when a confirmed replacement happened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub substrate_image_replacement: Option<SubstrateImageReplacement>,
    /// The offline limits the chosen profile replaced, old and new; present
    /// only when the node recorded different ones before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_limits_replacement: Option<OfflineLimitsReplacement>,
    /// The capacity issuance amendment a policy generation replacement made
    /// because its `native_capacity` policy differs from the one in force.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity_amendment: Option<crate::native_capacity::CapacityPolicyAmendmentReport>,
    /// Installed bindings this initialization's bundle replacement left
    /// pinning artifacts it removed, as the operator named them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub invalidated_bindings: Vec<ryeos_app::node_config::coherence::BindingRef>,
    /// The capabilities of the operation table the first holder's grant
    /// lacks, with the digest that confirms the list; present only when the
    /// grant lacks some. `applied` says whether this run added them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_holder_scope_additions: Option<first_holder_top_up::ScopeAdditions>,
    /// Registrations of bundles installed after the node was set up that this
    /// run moved from the superseded control directory to `.ryeos`, or, on a run that
    /// stops at the first holder's list, would move.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub registrations_re_pointed: Vec<registration_repoint::RegistrationRepoint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
}

/// The three offline limits a profile-selecting init replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OfflineLimitsReplacement {
    pub previous: ryeos_node_runtime::offline_limits::OfflineLimits,
    pub new: ryeos_node_runtime::offline_limits::OfflineLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubstrateImageReplacement {
    pub previous_image_digest: String,
    pub new_image_digest: String,
}

const INIT_COMPLETION_SCHEMA: &str = "ryeos/init-completion/v6";
/// Offline operations whose operator-signed request may authorize a reseal of
/// the completion. A staged bundle apply, a staged plan's apply and a bundle
/// replace change the registrations the completion seals, so the node
/// reseals under their request.
const COMPLETION_OPERATIONS: &[&str] = &[
    "node.bundle.apply-staged",
    "node.bundle.apply-staged-plan",
    "node.bundle.replace",
    "node.policy-apply",
    "node.reset.policy-generation",
    "node.capacity.reanchor",
    "node.operator.rotate",
    "node.limits.set",
];
/// The offline operation whose scope a key must hold to sign an init
/// completion in its own process: the completion seals the node's policy
/// generation, the act `node.reset.policy-generation` performs when queued.
pub(crate) const COMPLETION_OPERATION: &str = "node.reset.policy-generation";
/// The offline operation whose scope a key must hold to sign a capacity
/// policy amendment in its own process.
pub(crate) const AMENDMENT_OPERATION: &str = "node.policy-apply";
/// The offline operation whose scope a key must hold to sign the completion
/// a stopped bundle-set update installs: the update replaces installed
/// bundles, the act `node.bundle.replace` performs when queued.
pub const BUNDLE_SET_COMPLETION_OPERATION: &str = "node.bundle.replace";
const SUBSTRATE_IDENTITY_SCHEMA: &str = "ryeos/substrate-identity/v2";
const INIT_COMPLETION_MAX_BYTES: u64 = 384 * 1024;
const INIT_SEED_MAX_BYTES: u64 = ryeos_node_runtime::node_document::MAX_ITEM_BYTES;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitCompletionBody {
    schema: String,
    operator_fingerprint: String,
    node_fingerprint: String,
    vault_fingerprint: String,
    policy_generation_digest: String,
    substrate_identity_digest: String,
    registration_digests: BTreeMap<String, String>,
    capacity_account: crate::native_capacity::NativeCapacityAccountBinding,
    /// The bounds on offline requests this node holds. The profile the owner
    /// chose fills them at init and only `node.limits.set` changes them; every
    /// other reseal carries them forward. A completion without them refuses
    /// every offline request, typed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    offline_limits: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
    /// The digest of the active bundle-selection record this node's files
    /// must hold (`ActiveBundleSelection::digest`), or absent while no
    /// selection is active. A bundle-set update sets it; every other reseal
    /// carries it. The record is read only if it matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_selection_digest: Option<String>,
    /// Which key signed the completion and what vouches for the operator.
    authority: crate::apply_authority::Authority,
    /// Set only on the root a key rotation reseals: the retired key and the
    /// position of the rotation's entry in the authority log, which boot
    /// checks without reading any log body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotation: Option<root_judgement::RotationRecord>,
    /// Set when the node's authority log held an entry as this completion was
    /// sealed. Absent on a node's completion from before its log began, which
    /// is the one form an early read may judge without finding the signer's
    /// grant in the log: a node that has lost its log folder cannot clear it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    log_started: bool,
    /// The digest (`sha256:<hex>`) of the completion this one succeeds, or
    /// `null` on a root completion. Present on the wire either way: the
    /// signature covers it, so a document that omits it does not verify.
    previous_completion_digest: Option<String>,
}

/// Immutable deployment identity used when admitting independently published
/// bundle sets. The profile and host class are required-nullable so absence
/// is itself bound; a profile is always bound together with the host class
/// the deployment declared for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubstrateIdentity {
    pub schema: String,
    pub image_digest: String,
    pub protocol: u32,
    pub node_profile: Option<String>,
    pub host_class: Option<String>,
}

impl SubstrateIdentity {
    pub fn new(
        image_digest: String,
        protocol: u32,
        node_profile: Option<String>,
        host_class: Option<String>,
    ) -> Result<Self> {
        let identity = Self {
            schema: SUBSTRATE_IDENTITY_SCHEMA.to_owned(),
            image_digest,
            protocol,
            node_profile,
            host_class,
        };
        identity.validate()?;
        Ok(identity)
    }

    fn validate(&self) -> Result<()> {
        if self.schema != SUBSTRATE_IDENTITY_SCHEMA {
            bail!("unsupported substrate identity schema");
        }
        let digest = self
            .image_digest
            .strip_prefix("sha256:")
            .context("substrate image digest must use sha256:<lowercase-hex>")?;
        require_lower_hex_digest("substrate image digest", digest)?;
        if self.protocol == 0 {
            bail!("substrate protocol must be nonzero");
        }
        if let Some(profile) = &self.node_profile {
            ryeos_node_runtime::node_policy::generation::validate_init_profile_name(profile)
                .context("validate substrate node-profile binding")?;
        }
        validate_host_class_selection(self.node_profile.as_deref(), self.host_class.as_deref())
            .context("validate substrate host-class binding")?;
        Ok(())
    }

    /// The host class this identity binds. Every initialized node names one
    /// with its profile; an identity without one cannot vouch for any class.
    pub fn bound_host_class(&self) -> Result<&str> {
        self.host_class
            .as_deref()
            .context("this node's substrate identity binds no host class; initialize it with --node-profile and --host-class")
    }

    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        Ok(lillux::sha256_hex(
            lillux::canonical_json(&serde_json::to_value(self)?)?.as_bytes(),
        ))
    }
}

/// A profile is selected together with the host class the deployment
/// declares for it, and a host class only together with a profile.
fn validate_host_class_selection(
    node_profile: Option<&str>,
    host_class: Option<&str>,
) -> Result<()> {
    match (node_profile, host_class) {
        (Some(_), None) => bail!(
            "a node profile is selected with an explicit host class (--host-class); none was given"
        ),
        (None, Some(host_class)) => {
            bail!("host class `{host_class}` was given without a node profile to select it from")
        }
        (Some(_), Some(host_class))
            if !ryeos_engine::isolation::valid_host_class_name(host_class) =>
        {
            bail!("host class `{host_class}` is not a canonical name")
        }
        _ => Ok(()),
    }
}

/// `profile` narrowed to the host class the deployment named for it.
fn select_profile_host_class(
    name: &str,
    profile: &ryeos_node_runtime::node_policy::generation::NodeInitProfile,
    host_class: Option<&str>,
) -> Result<ryeos_node_runtime::node_policy::generation::NodeInitProfile> {
    validate_host_class_selection(Some(name), host_class)?;
    let host_class =
        host_class.context("a node profile is selected with an explicit host class")?;
    profile
        .for_host_class(host_class)
        .with_context(|| format!("select host class `{host_class}` of node profile {name}"))
}

fn substrate_identity_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/substrate-identity.json")
}

/// Record the offered substrate identity, or prove it equals the record.
///
/// With `authorized`, an offered identity whose image digest differs from the
/// record is accepted when the protocol and host class are those recorded;
/// the record is then left untouched and the previous identity is returned so
/// the caller rewrites it once the completion record is invalidated.
fn publish_substrate_identity(
    app_root: &Path,
    identity: &SubstrateIdentity,
    authorized: bool,
) -> Result<Option<SubstrateIdentity>> {
    identity.validate()?;
    let path = substrate_identity_path(app_root);
    if path.exists() {
        let current = load_substrate_identity_record(app_root)?;
        if current == *identity {
            return Ok(None);
        }
        if current.protocol != identity.protocol {
            bail!(
                "refusing to replace the initialized substrate identity: recorded protocol {} differs from offered protocol {}; a node's substrate protocol does not change",
                current.protocol,
                identity.protocol
            );
        }
        if current.host_class != identity.host_class {
            bail!(
                "refusing to replace the initialized substrate identity: recorded host class {} differs from offered host class {}; a node's host class does not change",
                current.host_class.as_deref().unwrap_or("none"),
                identity.host_class.as_deref().unwrap_or("none")
            );
        }
        if current.image_digest == identity.image_digest {
            bail!(
                "refusing to replace the initialized substrate identity: only the node profile differs from the record"
            );
        }
        if !authorized {
            bail!(
                "refusing to replace the initialized substrate identity: recorded image digest {} differs from offered image digest {}; moving to the offered image needs --replace-node-policy-generation --confirm-node-policy-generation-replacement --replace-substrate-identity --confirm-substrate-identity-replacement",
                current.image_digest,
                identity.image_digest
            );
        }
        return Ok(Some(current));
    }
    let bytes = serde_json::to_vec_pretty(identity)?;
    lillux::atomic_write(&path, &bytes)
        .map_err(|error| anyhow!("write substrate identity {}: {error}", path.display()))?;
    Ok(None)
}

/// Remove the substrate identity record a first-time init wrote, when that
/// init's definition admission fails. Does nothing unless `created_here`, so
/// a record that predates the invocation is never touched.
fn retire_first_init_identity(app_root: &Path, created_here: bool) -> Result<()> {
    if !created_here {
        return Ok(());
    }
    let path = substrate_identity_path(app_root);
    lillux::remove_file_durable(&path)
        .map_err(|error| anyhow!("remove substrate identity {}: {error}", path.display()))
}

/// Replace the recorded substrate identity with the authorized offered one.
fn replace_substrate_identity_record(app_root: &Path, identity: &SubstrateIdentity) -> Result<()> {
    identity.validate()?;
    let path = substrate_identity_path(app_root);
    let bytes = serde_json::to_vec_pretty(identity)?;
    lillux::atomic_write(&path, &bytes)
        .map_err(|error| anyhow!("rewrite substrate identity {}: {error}", path.display()))
}

/// The substrate-identity replacement flags are valid only as part of the
/// confirmed policy-generation replacement and only together.
fn require_substrate_replacement_flags(opts: &InitOptions) -> Result<()> {
    if !opts.replace_substrate_identity && !opts.confirm_substrate_identity_replacement {
        return Ok(());
    }
    if !(opts.replace_substrate_identity && opts.confirm_substrate_identity_replacement) {
        bail!(
            "--replace-substrate-identity and --confirm-substrate-identity-replacement are required together"
        );
    }
    if !opts.replace_node_policy_generation {
        bail!(
            "--replace-substrate-identity is valid only together with --replace-node-policy-generation"
        );
    }
    if opts.substrate_identity.is_none() {
        bail!(
            "--replace-substrate-identity needs the offered substrate identity (--substrate-image-digest/--substrate-protocol)"
        );
    }
    Ok(())
}

/// Record the node profile a policy-generation replacement selected in the
/// initialized substrate identity, leaving every other field of the identity
/// as recorded. A host class that disagrees with the recorded one is refused
/// before this runs; the rewritten identity is validated as a whole, so the
/// profile must still select the recorded host class.
fn rebind_substrate_node_profile(app_root: &Path, node_profile: Option<&str>) -> Result<()> {
    let recorded = load_substrate_identity_record(app_root)?;
    if recorded.node_profile.as_deref() == node_profile {
        return Ok(());
    }
    let mut rebound = recorded;
    rebound.node_profile = node_profile.map(str::to_owned);
    rebound.validate()?;
    let path = substrate_identity_path(app_root);
    let bytes = serde_json::to_vec_pretty(&rebound)?;
    lillux::atomic_write(&path, &bytes)
        .map_err(|error| anyhow!("rewrite substrate identity {}: {error}", path.display()))
}

/// A policy generation refused for a stale section schema, with the cure
/// naming this node's own installed profile and host class from its recorded
/// substrate identity. Any other error is returned unchanged. The identity is
/// read only to fill in the command; a node whose identity cannot be read
/// gets the command with placeholders.
pub fn name_policy_generation_cure(app_root: &Path, error: anyhow::Error) -> anyhow::Error {
    let Some(stale) =
        ryeos_node_runtime::node_policy::generation::NodePolicySectionSchemaStale::of(&error)
            .cloned()
    else {
        return error;
    };
    let (profile, host_class) = match load_substrate_identity_record(app_root) {
        Ok(identity) => (identity.node_profile, identity.host_class),
        Err(_) => (None, None),
    };
    stale
        .with_installed_profile(profile, host_class)
        .into_start_refusal()
}

fn load_substrate_identity_record(app_root: &Path) -> Result<SubstrateIdentity> {
    let path = substrate_identity_path(app_root);
    let bytes = lillux::read_regular_file_bounded_no_follow(&path, 16 * 1024)
        .with_context(|| format!("read substrate identity {}", path.display()))?;
    let identity: SubstrateIdentity = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse substrate identity {}", path.display()))?;
    identity.validate()?;
    Ok(identity)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitCompletionDocument {
    body: InitCompletionBody,
    /// The operator-signed request the node applied, when the node signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request: Option<crate::offline_operation::contract::SignedRequest>,
    /// The proof a bundle-set update's successor carries (the signer's key,
    /// the grant's log position, the node's prepared record). Absent, not
    /// null, on every other completion, so their bytes do not change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    update_proof: Option<update_proof::UpdateProof>,
    signature: String,
    /// On a completion a holder's key signed: the node key's signature over
    /// the same body, which the node writes only when it installs the
    /// completion. It is what start trusts to know that this node installed
    /// the document, since a key's signature still verifies after its grant
    /// ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_seal: Option<String>,
}

/// The node's seal over a key-signed completion body, as
/// [`InitCompletionDocument::node_seal`] holds it.
fn node_seal_for(
    authority: &crate::apply_authority::Authority,
    node_key: &Ed25519SigningKey,
    canonical: &[u8],
) -> Option<String> {
    matches!(authority, crate::apply_authority::Authority::Key { .. })
        .then(|| crate::offline_operation::contract::encode_signature(&node_key.sign(canonical)))
}

/// Refuse a key-signed completion the node did not seal: one a key signed
/// and someone placed on the volume without the node installing it.
fn require_node_seal(
    authority: &crate::apply_authority::Authority,
    node_seal: Option<&str>,
    node_key: &lillux::crypto::PublicKey,
    canonical: &[u8],
) -> Result<()> {
    crate::apply_authority::require_node_seal(
        authority,
        node_seal,
        node_key,
        canonical,
        "init_completion_unsealed",
        "the init completion",
    )
}

/// Explicit offline inputs used to prepare the completion fence for a
/// prospective stopped-node bundle-set transaction.  In particular, this API
/// never discovers an operator key from the app root or from `AppState`.
#[derive(Debug, Clone)]
pub struct ProspectiveInitCompletionInput {
    pub node_fingerprint: String,
    pub vault_fingerprint: String,
    pub policy_generation_digest: String,
    pub registration_digests: BTreeMap<String, String>,
    pub substrate_identity: Option<SubstrateIdentity>,
    pub capacity_account: crate::native_capacity::NativeCapacityAccountBinding,
    pub offline_limits: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
    /// The digest of the signer's grant, judged for the operation the
    /// completion records (see [`crate::apply_authority::judge_key`]).
    pub grant_digest: String,
    /// The active-selection digest the completion pins, or the previous
    /// completion's when `None`.
    pub active_selection_digest: Option<String>,
}

/// Operator authority supplied by the stopped-node caller.  Keeping the key
/// behind this narrow type prevents prospective completion construction from
/// silently falling back to an online node-owned key.
pub struct OfflineInitCompletionSigner {
    signing_key: Ed25519SigningKey,
}

impl OfflineInitCompletionSigner {
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        Ok(Self {
            signing_key: Ed25519SigningKey::from_pkcs8_pem(pem)
                .context("decode explicit offline init-completion signer")?,
        })
    }

    pub fn fingerprint(&self) -> String {
        compute_fingerprint(&self.signing_key.public_key())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProspectiveInitCompletion {
    pub bytes: Vec<u8>,
    pub document_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitCompletionReport {
    pub operator_fingerprint: String,
    pub node_fingerprint: String,
    pub vault_fingerprint: String,
    pub policy_generation_digest: String,
    pub substrate_identity: SubstrateIdentity,
    pub completion_digest: String,
    pub bundles_verified: usize,
    pub capacity_account: crate::native_capacity::NativeCapacityAccountBinding,
    pub offline_limits: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
    /// The digest of the active bundle-selection record the completion pins.
    pub active_selection_digest: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitPhase {
    PreparingLayout,
    InitializingIdentity,
    PinningTrust,
    DiscoveringBundles,
    VerifyingBundles,
    InstallingBundles,
    InitializingVault,
    Finalizing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitProgress {
    pub phase: InitPhase,
    pub completed: Option<usize>,
    pub total: Option<usize>,
    pub detail: Option<String>,
}

/// Run `ryeos init` end-to-end (Model B).
///
/// Order:
///   1. Layout: create `<app_root>/.ryeos/{node,state,bundles,config}`
///   2. Pin official publisher key into user trust dir + additional trust files
///   3. Verify the selected profile and refuse, before any key exists, when
///      its capability floor needs durable app-root storage the host lacks
///   4. Operator key (load-or-create at `<app_root>/.ryeos/node/operator/signing/private_key.pem`)
///   5. Node key (load-or-create at `<app_root>/.ryeos/node/identity/private_key.pem`)
///      and authoring key (load-or-create at
///      `<app_root>/.ryeos/node/authoring/signing/private_key.pem`)
///   6. Self-trust both keys (write signed `<fp>.toml` into user trust dir)
///   7. Discover bundles in `source_dir` — scan for child dirs containing `.ryeos/`
///   8. Install each discovered bundle + write registration record
///   9. Vault X25519 keypair
///   10. Post-init trust verification
pub fn run_init(opts: &InitOptions) -> Result<InitReport> {
    run_init_with_progress(opts, |_| Ok(()))
}

/// Read-only compatibility gate used before an installer changes lifecycle or
/// package state. Strict mode compiles the exact current generation through
/// the registered policy table. An explicitly selected schema cut instead
/// proves only the complete node-signed predecessor occupant, because decoding
/// retired section schemas is precisely what the cut must not require.
pub fn preflight_existing_policy_generation(app_root: &Path, schema_cut: bool) -> Result<()> {
    let trust = TrustStore::load_node_registry(app_root)
        .context("load node trust for policy-generation preflight")?;
    if schema_cut {
        ryeos_node_runtime::node_policy::generation::validate_schema_cut_policy_occupant(
            app_root, &trust,
        )
        .context("prove complete signed predecessor policy generation")
    } else {
        ryeos_node_runtime::node_policy::load_snapshot(
            app_root,
            &trust,
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )
        .map(|_| ())
        .context("compile current signed node policy generation")
    }
}

/// Digest of the node policy generation that replacing the node's policy from
/// the image seed `source_dir` would install. Nothing is written: the trust
/// the profile is verified under is the node's pinned trust plus the official
/// publisher and the named trust documents, held in memory. A request builder
/// pins this digest so the replacement refuses before any change if the seed
/// would install anything else.
pub fn prospective_replacement_policy_digest(
    app_root: &Path,
    source_dir: &Path,
    node_profile: &str,
    host_class: &str,
    trust_files: &[PathBuf],
    policy_carry: &ryeos_node_runtime::node_policy::generation::PolicyCarryChoices,
) -> Result<String> {
    let trust = TrustStore::load_node_registry(app_root)
        .context("load the node's pinned trust for the replacement profile")?;
    let official = decode_official_publisher_pubkey()?;
    let mut extra = vec![(official, "ryeos-official".to_owned())];
    for trust_file in trust_files {
        let content = fs::read_to_string(trust_file)
            .with_context(|| format!("read trust file {}", trust_file.display()))?;
        let doc = ryeos_engine::trust::PublisherTrustDoc::parse(&content)
            .map_err(|error| anyhow!("{error}"))?;
        let verifying_key = doc
            .decode_verifying_key()
            .map_err(|error| anyhow!("{error}"))?;
        extra.push((verifying_key, doc.owner));
    }
    let profile_trust = bootstrap_trust_store(Some(&trust), &extra)?;
    let profile = load_trusted_init_node_profile(source_dir, node_profile, &profile_trust)?;
    let profile = select_profile_host_class(node_profile, &profile, Some(host_class))?
        .admit_import_roots(app_root)
        .context("admit declared external-content import roots")?;
    let policy_table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
    let generation =
        profile.validated_generation(&policy_table, Path::new("selected-node-profile"))?;
    let update =
        ryeos_node_runtime::node_policy::generation::prepare_schema_cut_carrying_operator_policy(
            app_root,
            &trust,
            &policy_table,
            host_class,
            generation,
            policy_carry,
            Path::new("selected-node-profile"),
        )
        .context("carry operator-applied policy into the replacement generation")?;
    Ok(update.generation().digest().to_owned())
}

pub fn run_init_with_progress(
    opts: &InitOptions,
    mut observe: impl FnMut(&InitProgress) -> Result<()>,
) -> Result<InitReport> {
    run_init_internal(opts, None, &mut observe)
}

pub fn run_init_with_operator_ceremony(
    opts: &InitOptions,
    ceremony: InitOperatorCeremony,
    mut observe: impl FnMut(&InitProgress) -> Result<()>,
) -> Result<InitReport> {
    run_init_internal(opts, Some(ceremony), &mut observe)
}

fn run_init_internal(
    opts: &InitOptions,
    ceremony: Option<InitOperatorCeremony>,
    observe: impl FnMut(&InitProgress) -> Result<()>,
) -> Result<InitReport> {
    run_init_on_storage(
        opts,
        ceremony,
        lillux::process_control::RootStorageFacts::observe,
        observe,
    )
}

/// Initialization with the app-root storage observation supplied, so the
/// durable-storage refusal can be exercised for storage this host does not
/// have.
fn run_init_on_storage(
    opts: &InitOptions,
    ceremony: Option<InitOperatorCeremony>,
    observe_storage: impl FnOnce(&Path) -> lillux::process_control::RootStorageFacts,
    observe: impl FnMut(&InitProgress) -> Result<()>,
) -> Result<InitReport> {
    require_source_dir(opts)?;
    // Init is an offline mutation of the same node namespace owned by the
    // daemon. Acquire the exact operational lock before creating or changing
    // any app-root entry, and retain it through final completion testimony.
    let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(&opts.app_root),
    )
    .context(
        "node_running_trust_change: the node is running and holds its state lock, so an \
         initialization cannot change it; stop the node first",
    )?;
    run_init_journaled(
        opts,
        InitAuthority::OperatorProcess,
        ceremony,
        &state_lock,
        None,
        observe_storage,
        observe,
    )
}

fn require_source_dir(opts: &InitOptions) -> Result<()> {
    if !opts.source_dir.is_dir() {
        bail!(
            "bundle source directory not found: {}\n\
             \n\
             If you installed from a package, the default source is /usr/share/ryeos.\n\
             For development, use: ryeos init --source bundles\n\
             For Docker, use: ryeos init --source /opt/ryeos",
            opts.source_dir.display()
        );
    }
    Ok(())
}

/// Whose consent an initialization run records, and so whose key signs what
/// it produces.
#[derive(Clone, Copy)]
pub enum InitAuthority<'a> {
    /// The run is the operator's own command: the operator key on this
    /// volume is created if absent and signs the completion and any capacity
    /// amendment. Only the command-line tool runs this way.
    OperatorProcess,
    /// The run applies a queued offline operation. The daemon holds no
    /// operator key, so the node key signs under the operator-signed request,
    /// and the operator is the one the node already records.
    Request(crate::apply_authority::DocumentSigner<'a>),
    /// [`InitAuthority::Request`] for an operation whose policy change is an
    /// authority act: the generation is staged beside the live one, and the
    /// operation's `publish` puts it in place, through the act applier,
    /// from the staged directory's path.
    RequestAct(
        crate::apply_authority::DocumentSigner<'a>,
        &'a dyn Fn(&std::path::Path) -> Result<()>,
    ),
}

/// Initialization under a stopped-node state lock the caller already holds.
/// The lock must protect `opts.app_root`. When `expected_policy_generation`
/// is given, the prospective node policy generation must have exactly that
/// digest, and the call refuses before any installed bundle or completion
/// record changes when it does not.
pub fn run_init_under_lock(
    opts: &InitOptions,
    state_lock: &ryeos_node_runtime::state_lock::StateLock,
    expected_policy_generation: Option<&str>,
    authority: InitAuthority<'_>,
) -> Result<InitReport> {
    run_init_journaled(
        opts,
        authority,
        None,
        state_lock,
        expected_policy_generation,
        lillux::process_control::RootStorageFacts::observe,
        |_| Ok(()),
    )
}

/// What an app root holds that a resume must not touch: a completion record,
/// the accounting ledger or its anchor, the capacity issuance, or an installed
/// bundle registration. The substrate identity, the keys and the signer
/// registry are not here: a first initialization writes them before its
/// sandbox admission, and a resume reuses them.
fn root_holds_resume_blockers(
    app_root: &Path,
    prior: &PriorNodeState,
) -> Result<Vec<&'static str>> {
    let mut held = Vec::new();
    if prior.completion_present {
        held.push("an init completion record");
    }
    let ai = app_root.join(ryeos_engine::AI_DIR);
    for (name, what) in [
        (
            ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME,
            "the accounting ledger",
        ),
        (
            ryeos_app::accounting_anchor::ACCOUNTING_ANCHOR_FILENAME,
            "the accounting anchor",
        ),
    ] {
        if fs::symlink_metadata(ai.join("state").join(name)).is_ok() {
            held.push(what);
        }
    }
    if fs::symlink_metadata(ai.join("node/native-capacity")).is_ok() {
        held.push("the capacity ledger");
    }
    if fs::symlink_metadata(ai.join("config/onboarding/native-capacity-issuance.json")).is_ok() {
        held.push("the capacity issuance");
    }
    if let Some(dir) = lillux::PinnedDirectory::open(&ai.join("node/bundles"))?
        && !dir.entries_no_follow()?.is_empty()
    {
        held.push("a bundle registration");
    }
    Ok(held)
}

/// What kind of start this initialization is, judged from the app root before
/// anything is written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StartKind {
    /// No operator key yet: a first initialization.
    First,
    /// A root a failed first initialization left with an operator key and
    /// none of the things a resume must not touch. Its keys are reused and
    /// its capacity issuance, which was never written, is minted as for a
    /// first initialization.
    Resume,
    /// A finished node, or one whose own replacement transaction is open.
    Existing,
}

impl StartKind {
    /// A failure of this run may roll back what it creates.
    fn rolls_back(self) -> bool {
        self != StartKind::Existing
    }
}

/// A root that holds a key and more, without a completion record or an open
/// transaction of the node's own, is refused by name.
fn classify_start(opts: &InitOptions, authority: InitAuthority<'_>) -> Result<StartKind> {
    if !matches!(authority, InitAuthority::OperatorProcess) {
        return Ok(StartKind::Existing);
    }
    let key_path =
        ryeos_engine::roots::RuntimeRoot::new(opts.app_root.clone()).operator_signing_key_path();
    let key_on_volume = match fs::symlink_metadata(&key_path) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(error).with_context(|| format!("inspect key {}", key_path.display()));
        }
    };
    let prior = PriorNodeState::observe(&opts.app_root)?;
    // A finished node, or one with its own transaction open, is an existing
    // node whether or not its operator key is on this volume: a key the
    // operator supplied is never written there.
    if prior.completion_present
        || init_transaction_marker_path(&opts.app_root)
            .try_exists()
            .context("inspect the init transaction record")?
    {
        return Ok(StartKind::Existing);
    }
    // Without the key on the volume, what the root holds decides: nothing of
    // a node's identity is a first run, and what a failed first run left is
    // handled as it is for a root that holds the key.
    if !key_on_volume && !prior.identity_state_present {
        return Ok(StartKind::First);
    }
    let held = root_holds_resume_blockers(&opts.app_root, &prior)?;
    if held.is_empty() {
        return Ok(StartKind::Resume);
    }
    bail!(
        "init_incomplete_root: {} holds an operator key and {}, but no init completion record; \
         it is neither a root a failed first initialization left nor a finished node, so init \
         will not continue it. Restore the node's state, or move the app root aside to start over.",
        opts.app_root.display(),
        held.join(" and ")
    )
}

/// Initialization with the first-run guarantee: a first initialization that
/// fails after its first write leaves the app root as it found it. A run on an existing node never
/// rolls anything back.
fn run_init_journaled(
    opts: &InitOptions,
    authority: InitAuthority<'_>,
    ceremony: Option<InitOperatorCeremony>,
    state_lock: &ryeos_node_runtime::state_lock::StateLock,
    expected_policy_generation: Option<&str>,
    observe_storage: impl FnOnce(&Path) -> lillux::process_control::RootStorageFacts,
    observe: impl FnMut(&InitProgress) -> Result<()>,
) -> Result<InitReport> {
    let journal = if classify_start(opts, authority)?.rolls_back() {
        Some(rollback::FirstInitJournal::begin(
            &opts.app_root.join(ryeos_engine::AI_DIR),
        )?)
    } else {
        None
    };
    let result = run_init_under_lock_on_storage(
        opts,
        authority,
        ceremony,
        state_lock,
        expected_policy_generation,
        observe_storage,
        observe,
    );
    match (result, journal) {
        (Err(error), Some(journal)) => match journal.roll_back() {
            Ok(removed) => {
                tracing::warn!(
                    removed = removed.len(),
                    "first initialization failed; removed what it created"
                );
                Err(error)
            }
            Err(rollback) => Err(error.context(format!(
                "first initialization also failed to roll back: {rollback:#}"
            ))),
        },
        (result, _) => result,
    }
}

fn run_init_under_lock_on_storage(
    opts: &InitOptions,
    authority: InitAuthority<'_>,
    mut ceremony: Option<InitOperatorCeremony>,
    state_lock: &ryeos_node_runtime::state_lock::StateLock,
    expected_policy_generation: Option<&str>,
    observe_storage: impl FnOnce(&Path) -> lillux::process_control::RootStorageFacts,
    mut observe: impl FnMut(&InitProgress) -> Result<()>,
) -> Result<InitReport> {
    let mut progress = |phase, completed, total, detail: Option<String>| {
        observe(&InitProgress {
            phase,
            completed,
            total,
            detail,
        })
    };
    progress(InitPhase::PreparingLayout, None, None, None)?;
    // ── 0. Source exists? ──
    require_source_dir(opts)?;
    // A node that still keeps its operator key where an older layout did must
    // be moved by hand; init never mints a second operator identity beside it.
    crate::operator_layout::check_operator_layout(&opts.app_root)?;
    state_lock
        .ensure_protects_app_root(&opts.app_root)
        .context("initialization needs the state lock of the app root it initializes")?;

    require_substrate_replacement_flags(opts)?;

    // What exists before this ceremony writes anything decides whether it may
    // mint a node's first capacity issuance.
    let prior = PriorNodeState::observe(&opts.app_root)?;
    let start = classify_start(opts, authority)?;
    let resuming = start == StartKind::Resume;

    // ── 1. Layout ──
    create_layout(&opts.app_root)?;
    let mut pending_substrate_replacement: Option<(SubstrateIdentity, SubstrateIdentity)> = None;
    // True only when this invocation is about to write the identity record.
    // An app root that already holds one is never rolled back.
    let identity_created_here =
        opts.substrate_identity.is_some() && !substrate_identity_path(&opts.app_root).exists();
    match &opts.substrate_identity {
        Some(identity) => {
            identity.validate()?;
            if identity.node_profile != opts.node_profile {
                bail!("substrate identity node-profile binding disagrees with initialization");
            }
            if identity.host_class != opts.host_class {
                bail!("substrate identity host-class binding disagrees with initialization");
            }
            pending_substrate_replacement = publish_substrate_identity(
                &opts.app_root,
                identity,
                opts.replace_substrate_identity,
            )?
            .map(|previous| (previous, identity.clone()));
        }
        None => {
            let recorded = load_substrate_identity_record(&opts.app_root).context(
                "fresh initialization requires explicit --substrate-image-digest and --substrate-protocol",
            )?;
            if opts.host_class.is_some() && recorded.host_class != opts.host_class {
                bail!(
                    "host class {} disagrees with the class this node was initialized under ({}); \
                     a node's host class does not change",
                    opts.host_class.as_deref().unwrap_or("none"),
                    recorded.host_class.as_deref().unwrap_or("none")
                );
            }
        }
    }
    if let Some(name) = opts.node_profile.as_deref() {
        validate_host_class_selection(Some(name), opts.host_class.as_deref())?;
    }
    let bootstrap_config =
        ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
            app_root: Some(opts.app_root.clone()),
            bind: opts.bind,
            uds_path: opts.uds_path.clone(),
            ..Default::default()
        })
        .context("resolve node bootstrap configuration")?;
    ryeos_node_runtime::config::seed_bootstrap_config(&bootstrap_config, state_lock)
        .context("seed node bootstrap configuration")?;
    // ── 2. Publisher keys, held in memory ──
    progress(InitPhase::PinningTrust, None, None, None)?;
    // Owner label must match the bundle pipeline (`populate-bundles.sh --owner
    // ryeos-official`, all release Dockerfiles). The label is informational, but
    // bundle preflight compares it, so a divergence used to brick boot (the
    // mismatch is now a warning, not fatal — see ryeos-bundle preflight).
    //
    // No node key exists yet on a fresh node, so these keys cannot be recorded
    // in the node-signed registry until the node key is created below. They
    // verify the selected profile from memory until then.
    let official_publisher_vk = decode_official_publisher_pubkey()?;
    let mut publisher_pins = vec![(official_publisher_vk, "ryeos-official".to_owned())];
    for trust_file in &opts.trust_files {
        publisher_pins.push(
            read_trust_file(trust_file)
                .with_context(|| format!("read trust file {}", trust_file.display()))?,
        );
    }
    let existing_registry = load_existing_registry(&opts.app_root)?;
    if let Some(registry) = existing_registry.as_ref() {
        for (key, _) in &publisher_pins {
            let fingerprint = compute_fingerprint(key);
            if let Some(record) = registry.signer(&fingerprint)
                && record.status == ryeos_engine::trust::SignerStatus::Revoked
            {
                return Err(anyhow!(ryeos_engine::trust::TrustError::SignerRevoked {
                    fingerprint,
                    label: record.label.clone(),
                }));
            }
        }
    }
    let bootstrap_trust = bootstrap_trust_store(existing_registry.as_ref(), &publisher_pins)?;
    refuse_known_public_trust_in_mixed_set(opts, &publisher_pins)?;

    // ── 3. Durable storage the selected profile requires ──
    // Publisher trust is pinned, so the profile verifies now. A node whose
    // floor needs durable app-root storage is refused here, before any key
    // or identity exists: on storage that does not survive a restart, each
    // attempt would otherwise mint a new identity that nothing can pace.
    if let Some(name) = opts.node_profile.as_deref() {
        let profile = load_trusted_init_node_profile(&opts.source_dir, name, &bootstrap_trust)?;
        let profile = select_profile_host_class(name, &profile, opts.host_class.as_deref())?;
        require_profile_storage(name, &profile, &opts.app_root, observe_storage)?;
        // Only where this run mints the node's first keys: a re-init or a
        // request the daemon applies runs where no probe can say anything new
        // (the daemon is not dumpable, and its forked probe could not map ids).
        if start != StartKind::Existing {
            require_profile_host_check(name, &profile)?;
        }
    }

    // ── 4. User key ──
    progress(InitPhase::InitializingIdentity, None, None, None)?;
    let user_key_path =
        ryeos_engine::roots::RuntimeRoot::new(opts.app_root.clone()).operator_signing_key_path();
    if let Some(ceremony) = ceremony.as_ref() {
        validate_operator_ceremony(ceremony)?;
    }
    let contribution = ceremony
        .as_mut()
        .and_then(|ceremony| ceremony.entropy_contribution.take());
    let supplied = ceremony
        .as_mut()
        .and_then(|ceremony| ceremony.supplied_key.take());
    // A key that is neither this node's operator key nor its genesis one, and
    // holds a first holder's grant, only signs that holder's top-up: it is
    // never bound as the node's operator key.
    let (supplied, top_up_signer) =
        split_second_holder_key(&opts.app_root, start, authority, supplied, &user_key_path)?;
    // On a node whose operator key is held off its volume, a second first
    // holder's run is its own top-up and nothing else.
    if let Some(holder_key) = top_up_signer.as_ref()
        && second_holder_off_volume::operator_key_off_volume(&opts.app_root, &user_key_path)?
    {
        let confirm = ceremony
            .as_ref()
            .and_then(|ceremony| ceremony.confirm_first_holder_scope_additions.as_deref());
        // What the report needs is read before the top-up writes.
        let (node_key, mut report) = second_holder_off_volume::read_report(opts)?;
        report.first_holder_scope_additions =
            first_holder_top_up::run(&opts.app_root, state_lock, &node_key, holder_key, confirm)?;
        return Ok(report);
    }
    let node_key_path = opts
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("identity")
        .join("private_key.pem");
    let operator_key_supplied = supplied.is_some();
    let confirm_scope_additions = ceremony
        .as_ref()
        .and_then(|ceremony| ceremony.confirm_first_holder_scope_additions.clone());
    let extra_holders = ceremony
        .as_mut()
        .map(|ceremony| std::mem::take(&mut ceremony.holders))
        .unwrap_or_default();
    let node_name = ceremony
        .as_mut()
        .and_then(|ceremony| ceremony.node_name.take());
    // The custody genesis states for the operator's key: the init-made key
    // is a file on the node's volume; a supplied key's custody is what the
    // operator states for it, and stating none is refused.
    let holder_custody = match supplied.as_ref() {
        Some(supplied) => supplied.custody.context(
            "genesis_holder_custody_missing: a supplied operator key needs its custody stated \
             with --operator-custody (file or hardware_store)",
        )?,
        None => ryeos_node_runtime::condition::KeyCustody::NodeVolumeFile,
    };
    let (user_key, user_vk, user_fp) = match authority {
        InitAuthority::OperatorProcess => {
            let (user_key, user_key_created, contribution_digest) = match supplied {
                Some(supplied) => {
                    ensure!(
                        contribution.is_none(),
                        "operator_key_supplied_with_entropy: an entropy contribution seeds a key \
                         this init creates; a supplied operator key is used as it is"
                    );
                    refuse_stray_volume_operator_key(&opts.app_root, &user_key_path)?;
                    require_no_other_volume_operator_key(&user_key_path, &supplied)?;
                    (supplied.key, false, None)
                }
                None => {
                    require_operator_key_a_keyless_init_may_use(&opts.app_root, &user_key_path)?;
                    load_or_create_operator_key(&user_key_path, contribution)
                        .with_context(|| format!("user key at {}", user_key_path.display()))?
                }
            };
            let user_fp = compute_fingerprint(&user_key.public_key());
            refuse_operator_key_equal_to_existing_node_key(&node_key_path, &user_fp)?;
            ensure_operator_genesis(
                &opts.app_root,
                &user_key,
                &user_fp,
                ceremony.as_ref().map(|ceremony| &ceremony.profile),
                user_key_created,
                contribution_digest.as_deref(),
            )?;
            let user_vk = user_key.public_key();
            (Some(user_key), user_vk, user_fp)
        }
        InitAuthority::Request(_) | InitAuthority::RequestAct(..) => {
            // The operator is the one the node already records; its key is
            // not here and is not needed.
            let operator = ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(
                &opts.app_root,
            )?;
            (
                None,
                operator.verifying_key().clone(),
                operator.fingerprint().to_owned(),
            )
        }
    };
    // The request that authorizes this run, when it is not the operator's
    // own process. In the operator's own process each document the run signs
    // is judged against the key's grant for that document's operation, when
    // it is made, and records the grant's digest.
    let request_signer = match authority {
        InitAuthority::OperatorProcess => None,
        InitAuthority::Request(signer) | InitAuthority::RequestAct(signer, _) => Some(signer),
    };

    // ── 5. Node key ──
    let (node_key, node_key_created) = load_or_create_key(&node_key_path)
        .with_context(|| format!("node key at {}", node_key_path.display()))?;
    let node_fp = compute_fingerprint(&node_key.public_key());
    ensure!(
        node_fp != user_fp,
        "operator_key_is_node_key: the operator key and the node key are the same key; they \
         must be distinct"
    );
    let public_identity_path = node_key_path.with_file_name("public-identity.json");
    let node_identity = ryeos_node_runtime::identity::NodeIdentity::load(&node_key_path)
        .with_context(|| format!("load node identity {}", node_key_path.display()))?;
    match &node_name {
        Some(name) => {
            ensure!(
                !public_identity_path.exists(),
                "node_name_after_first_run: this node already has a public identity; \
                 give it a new name with `ryeos node rename`"
            );
            node_identity.write_named_public_identity_at(
                &public_identity_path,
                &lillux::time::iso8601_now(),
                Some(name),
            )
        }
        None => node_identity.write_public_identity_keeping_name(&public_identity_path),
    }
    .with_context(|| {
        format!(
            "write node public identity {}",
            node_key_path
                .with_file_name("public-identity.json")
                .display()
        )
    })?;

    // ── 5a. Authoring key ──
    // The daemon signs runtime-authored items with this key, never with the
    // node key or the operator key. It lives in its own key home and is
    // pinned below with a scope that admits no kind.
    let authoring_key_path =
        ryeos_engine::roots::RuntimeRoot::new(opts.app_root.clone()).authoring_signing_key_path();
    let (authoring_key, _) = load_or_create_key(&authoring_key_path)
        .with_context(|| format!("authoring key at {}", authoring_key_path.display()))?;
    let authoring_fp = compute_fingerprint(&authoring_key.public_key());

    // ── 5b. Record the signers in the node-signed registry ──
    // The node key is the implicit root and gets no record. Publishers (the
    // official key and each --trust-file) are pinned for bundle space; the
    // operator for project and node space.
    let mut registry_pins: Vec<(
        PublicKey,
        String,
        ryeos_engine::trust::SignerRole,
        ryeos_engine::trust::SignerScope,
    )> = publisher_pins
        .iter()
        .map(|(key, label)| {
            (
                key.clone(),
                label.clone(),
                ryeos_engine::trust::SignerRole::Publisher,
                ryeos_engine::trust::SignerScope::publisher_default(),
            )
        })
        .collect();
    registry_pins.push((
        user_vk.clone(),
        "user".to_owned(),
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope::operator_default(),
    ));
    registry_pins.push((
        authoring_key.public_key(),
        "authoring".to_owned(),
        ryeos_engine::trust::SignerRole::Authoring,
        ryeos_engine::trust::SignerScope::authoring_default(),
    ));
    let init_request_digest =
        lillux::sha256_hex(format!("ryeos/init-trust/v1:{user_fp}:{node_fp}").as_bytes());
    crate::trust_registry::record_init_signers(
        &opts.app_root,
        state_lock,
        &crate::trust_registry::Actor {
            node_key: &node_key,
            operator: &user_fp,
            request_digest: &init_request_digest,
        },
        &registry_pins,
    )
    .context("record init signers in the node trust registry")?;

    // ── 6. Discover bundles in source_dir ──
    progress(InitPhase::DiscoveringBundles, None, None, None)?;
    let mut discovered = discover_bundles(&opts.source_dir)?;
    if discovered.is_empty() {
        bail!(
            "no bundles found in {} — expected immediate child directories \
             containing a `.ryeos/` subdirectory",
            opts.source_dir.display()
        );
    }
    tracing::info!(
        source = %opts.source_dir.display(),
        bundles = ?discovered.iter().map(|(n, _)| n).collect::<Vec<_>>(),
        "discovered bundles"
    );

    // A publisher-signed bootstrap profile selects the exact bundle inventory
    // and proposes the first complete policy generation. Init never turns
    // bundle registrations or bundle names into parallel policy authority.
    let seed_trust_store = TrustStore::load_node_registry(&opts.app_root)
        .context("load trust store for source-root seed data")?;
    let selected_profile_load = opts
        .node_profile
        .as_deref()
        .map(|name| {
            load_trusted_init_node_profile_with_digest(&opts.source_dir, name, &seed_trust_store)
                .and_then(|(profile, digest)| {
                    select_profile_host_class(name, &profile, opts.host_class.as_deref())
                        .map(|profile| (profile, digest))
                })
                .and_then(|(profile, digest)| {
                    profile
                        .admit_import_roots(&opts.app_root)
                        .context("admit declared external-content import roots")
                        .map(|profile| (profile, digest))
                })
        })
        .transpose()?;
    let selected_profile_digest = selected_profile_load
        .as_ref()
        .map(|(_, digest)| digest.clone());
    let selected_node_profile = selected_profile_load.map(|(profile, _)| profile);
    if let Some(profile) = selected_node_profile.as_ref() {
        let mut available = discovered.into_iter().collect::<BTreeMap<_, _>>();
        let mut selected = Vec::with_capacity(profile.exact_bundles().len());
        for name in profile.exact_bundles() {
            let source = available.remove(name).with_context(|| {
                format!(
                    "selected node profile requires bundle `{name}`, but it is absent from {}",
                    opts.source_dir.display()
                )
            })?;
            selected.push((name.clone(), source));
        }
        if !available.is_empty() {
            tracing::debug!(
                profile = opts.node_profile.as_deref().unwrap_or("<existing>"),
                ignored = ?available.keys().collect::<Vec<_>>(),
                "ignoring source bundles outside the exact selected initialization profile"
            );
        }
        discovered = selected;
    }
    let config_table = ryeos_app::node_config::NodeConfigTable::new();
    let policy_table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
    if !opts.replace_node_policy_generation && !opts.policy_carry.is_empty() {
        bail!("--keep-section and --reset-section apply only to a policy generation replacement");
    }
    let current_node_policy_generation = if opts.replace_node_policy_generation {
        ryeos_node_runtime::node_policy::generation::validate_schema_cut_policy_occupant(
            &opts.app_root,
            &seed_trust_store,
        )
        .context("prove existing signed policy generation for explicit schema cut")?;
        None
    } else {
        ryeos_node_runtime::node_policy::generation::load_optional_policy_generation(
            &opts.app_root,
            &seed_trust_store,
            &policy_table,
        )
        .map_err(|error| name_policy_generation_cure(&opts.app_root, error))
        .context("load current node policy generation")?
    };
    let selected_generation = selected_node_profile
        .as_ref()
        .map(|profile| {
            profile.validated_generation(&policy_table, Path::new("selected-node-profile"))
        })
        .transpose()?;
    let selected_node_policy_update = match (
        current_node_policy_generation.as_ref(),
        selected_generation,
    ) {
        (None, None) => {
            bail!(
                "init_node_profile_missing: node initialization requires an explicit publisher-signed --node-profile"
            )
        }
        (None, Some(selected)) if opts.replace_node_policy_generation => Some(
            ryeos_node_runtime::node_policy::generation::prepare_schema_cut_carrying_operator_policy(
                &opts.app_root,
                &seed_trust_store,
                &policy_table,
                opts.host_class
                    .as_deref()
                    .context("a policy generation replacement names the node's host class")?,
                selected,
                &opts.policy_carry,
                Path::new("selected-node-profile"),
            )
            .context("carry operator-applied policy into the replacement generation")?,
        ),
        (None, Some(selected)) => {
            Some(ryeos_node_runtime::node_policy::generation::NodePolicyUpdate::initial(selected))
        }
        (Some(_), None) => None,
        // Sections the operator applied stay theirs: the profile matches when
        // every other section does.
        (Some(current), Some(selected))
            if &selected.with_operator_sections_of(current) == current.policies() =>
        {
            None
        }
        (Some(current), Some(selected)) => bail!(
            "selected node profile conflicts with the existing node policy generation in the sections {}; use explicit stopped-node policy changes",
            policy_conflict::differing_sections(
                &selected.with_operator_sections_of(current),
                current.policies()
            )
            .join(", ")
        ),
    };

    // ── 6b. Build source bundle plan ──
    // Planning is always performed, even when `skip_preflight` is true: the
    // flag skips verification jobs only, not manifest policy, ordering,
    // duplicate-provider checks, or cycle checks.
    let candidates: Vec<PlanInput> = discovered
        .iter()
        .map(|(name, source_path)| PlanInput {
            name: name.clone(),
            source: BundleSource::SourceDir(source_path.clone()),
        })
        .collect();
    let plan = build_plan(BundlePlanMode::InitSourceSet, &candidates, &[])
        .context("bundle source-set planning")?;
    tracing::info!(
        order = ?plan.install_order,
        "installation order determined"
    );

    // Prove the complete source generation can become the next immutable
    // runtime before the first installed bundle is touched. This privileged
    // admission is mandatory even for test-only `skip_preflight`: that flag
    // may skip ordinary candidate execution, never selected-backend capture or
    // next-boot registry construction.
    let prospective_roots = plan
        .bundles
        .values()
        .map(|bundle| bundle.source.root_path().clone())
        .collect::<Vec<_>>();
    let prospective_policy_generation = selected_node_policy_update
        .as_ref()
        .map(|update| update.generation())
        .or(current_node_policy_generation.as_ref())
        .context("init has no complete prospective node policy generation")?;
    if let Some(expected) = expected_policy_generation
        && prospective_policy_generation.digest() != expected
    {
        bail!(
            "the policy generation this initialization would install has digest {}, not the {expected} the request pinned; nothing was changed",
            prospective_policy_generation.digest()
        );
    }
    let prospective_records = prospective_bundle_records(&plan, None);
    let prospective_policy = ryeos_node_runtime::node_policy::compile_generation(
        &opts.app_root,
        &policy_table,
        prospective_policy_generation,
        &node_fp,
    )
    .context("compile prospective init node policy")?;
    let command_registration = prospective_policy.require::<
        ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority,
    >()?;
    let prospective_loader = ryeos_app::node_config::loader::NodeConfigLoader {
        app_root: &opts.app_root,
        trust_store: &seed_trust_store,
    };
    let prospective_config = prospective_loader
        .load_full(
            &config_table,
            &prospective_records,
            command_registration,
            &policy_table,
        )
        .context("prospective init source set has invalid node configuration")?;
    // A replacement must not silently leave installed bindings pinning the
    // payloads it removes: the first produce, qualify or launch through them
    // would fail. Checked before any installed tree moves.
    let invalidated_bindings = check_replacement_bindings(
        &opts.app_root,
        &plan,
        selected_node_profile.is_some(),
        &prospective_config,
        &seed_trust_store,
        &opts.invalidate_bindings,
    )?;
    let isolation_policy =
        prospective_policy.require::<ryeos_engine::isolation::IsolationPolicy>()?;
    let prospective_isolation = ryeos_node_runtime::engine_init::admit_node_bundle_roots(
        &opts.app_root,
        &prospective_roots,
        &seed_trust_store,
        isolation_policy,
        prospective_policy.section_digest::<ryeos_engine::isolation::IsolationPolicy>()?,
    )
    .map_err(|error| {
        // Admission needs the node key and trust registry, which exist only
        // after the identity record, so it cannot run first. A first-time init
        // that fails it retires the record it wrote: the app root stays
        // uninitialized and a retry may choose another host class.
        let retired = retire_first_init_identity(&opts.app_root, identity_created_here);
        let declared = opts
            .node_profile
            .as_deref()
            .and_then(|name| {
                load_trusted_init_node_profile(&opts.source_dir, name, &seed_trust_store).ok()
            })
            .and_then(|profile| profile.host_classes().ok())
            .unwrap_or_default();
        let recorded_host_class = if identity_created_here {
            None
        } else {
            load_substrate_identity_record(&opts.app_root)
                .ok()
                .and_then(|identity| identity.host_class)
        };
        let refusal = enforced_admission_refusal(
            isolation_policy,
            &declared,
            recorded_host_class.as_deref(),
            error,
        );
        match retired {
            Ok(()) => refusal,
            Err(retire_error) => refusal.context(format!(
                "also failed to retire the substrate identity this init wrote: {retire_error:#}"
            )),
        }
    })?;

    // Re-init inherits the existing immutable node policy, but resolves its
    // selected backend and all supporting kinds through the prospective source
    // generation. Consulting the predecessor installed generation here would
    // make a clean schema cut impossible: an obsolete bundle could prevent the
    // very init transaction that atomically replaces it. The prospective
    // admission above still fails closed on the signed policy and proves the
    // exact signed definition generation before any installed tree moves.
    // The installer is not the supervised node controller. It must not probe
    // or allocate that controller's process scopes here. Validators still use
    // enforced ordinary subprocess isolation; daemon startup separately owns
    // complete host qualification before accepting scoped execution.
    let isolation = Arc::clone(&prospective_isolation);

    // One parse cache for the source pass and every staging pass: a staged
    // file whose bytes match a source file already parsed is not parsed again.
    let parse_results = Arc::new(ryeos_engine::parsers::ParseResultCache::default());
    if !opts.skip_preflight {
        progress(
            InitPhase::VerifyingBundles,
            Some(0),
            Some(plan.verification_jobs.len()),
            None,
        )?;
        for (index, job) in plan.verification_jobs.iter().enumerate() {
            progress(
                InitPhase::VerifyingBundles,
                Some(index),
                Some(plan.verification_jobs.len()),
                Some(job.subject.clone()),
            )?;
            ryeos_bundle::preflight::preflight_verify_bundle_in_context_with_parse_results(
                &job.subject_root,
                &job.dependency_roots,
                &opts.app_root,
                Arc::clone(&isolation),
                &parse_results,
            )
            .with_context(|| {
                format!("verify {} source against pinned publisher key", job.subject)
            })?;
        }
    }

    // ── 6c. Capacity issuance for a replacement ──
    // The capacity issuance pins the `native_capacity` policy it was granted
    // under. A replacement whose policy differs (the operator reset that
    // section, or the profile changed one the operator never applied)
    // amends the issuance in this same stopped-node transaction, as
    // `policy-apply native_capacity` does. Its checks run here, before the
    // completion record is removed, so a refusal changes nothing; the
    // amendment itself is made just before the generation is published.
    let prospective_capacity_policy = prospective_policy
        .require::<ryeos_node_runtime::node_policy::sections::native_capacity::NodeNativeCapacityPolicy>()?;
    let capacity_amendment_due = if opts.replace_node_policy_generation
        && selected_node_policy_update.is_some()
        && capacity_issuance_present(&opts.app_root)?
    {
        let check = crate::native_capacity::check_capacity_policy_amendment(
            &opts.app_root,
            state_lock,
            &user_fp,
            prospective_capacity_policy,
        )
        .context(
            "policy generation replacement refused before any change: the capacity issuance \
             cannot take the replacement's native_capacity policy; when an incarnation debit is \
             outstanding or the account image does not fit, settle the account with \
             `ryeos node capacity reissue --reason \"...\"`, then rerun the replacement",
        )?;
        // An interrupted replacement may already have amended the issuance
        // and still owe its evidence line; amending again converges on the
        // same document and records it.
        check == crate::native_capacity::CapacityPolicyAmendmentCheck::Needed
            || !init_completion_path(&opts.app_root).exists()
    } else {
        false
    };

    // ── 7. Install each bundle (atomic stage → swap) ──
    // Serialize the entire installed-set mutation. Each per-name transaction
    // below is acquired through this guard, preserving global -> per-name lock
    // order while dependency generations are activated in plan order.
    let bundle_registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(&opts.app_root)?;
    // A holder's grant is topped up, or recorded in the authority log, before
    // anything else changes: the completion this run seals is judged against
    // the grant as it then stands, and names a grant the log holds.
    let first_holder_scope_additions = match (
        start,
        authority,
        top_up_signer.as_ref().or(user_key.as_ref()),
    ) {
        (StartKind::Existing, InitAuthority::OperatorProcess, Some(key)) => {
            first_holder_top_up::run(
                &opts.app_root,
                state_lock,
                &node_key,
                key,
                confirm_scope_additions.as_deref(),
            )?
        }
        _ => None,
    };
    // What the node recorded before this init changed anything: the removal
    // below takes the completion on every init, so the record can only be
    // read before it. It is read after the holder's grant is recorded in the
    // authority log, because a node from before the log holds a completion
    // whose root names a grant the log does not yet hold. A record that fails
    // its integrity check is an error here, never "no limits": sealing
    // nothing would drop every limit offline requests are judged by. The
    // read waives only that the signer's grant is in the log: a bare run
    // over a node from before the log has not recorded it yet, and what is
    // read is carried into a completion that is judged afresh.
    let previous_offline_limits =
        sealed_limits(read_sealed_completion_judged(&opts.app_root, None, true)?)?;
    // Registrations of bundles installed after genesis that still name the
    // superseded control directory, every one checked before anything is written. The
    // completion's pinned digests are read here, before the removal below
    // takes the completion.
    // A run that selects a profile removes every installed bundle outside
    // its plan below, so there is nothing of those to re-point.
    let repoints = if selected_node_profile.is_some() {
        Vec::new()
    } else {
        registration_repoint::plan(
            &opts.app_root,
            &node_key.public_key(),
            &node_fp,
            &plan.install_order,
            read_sealed_completion_judged(&opts.app_root, None, true)?
                .map(|sealed| sealed.document.body.registration_digests)
                .as_ref(),
        )?
    };
    // A run that is not ending on the first holder's top-up list moves the
    // registrations now: the first holder's roles are read through every
    // registration, so one that still names the superseded directory would
    // leave them unreadable for the judging below.
    if first_holder_scope_additions
        .as_ref()
        .is_none_or(|additions| additions.applied)
    {
        registration_repoint::apply(&opts.app_root, &node_key, &repoints)?;
    }
    // A run that ends on the first holder's top-up list changes nothing.
    let list_only_report = |additions: Option<first_holder_top_up::ScopeAdditions>,
                            needed_by_run: Option<String>|
     -> Result<InitReport> {
        let vault_public = lillux::vault::read_public_key(
            &opts
                .app_root
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("vault")
                .join("public_key.pem"),
        )
        .context("read the node's vault public key")?;
        Ok(InitReport {
            app_root: opts.app_root.clone(),
            user_key_fingerprint: user_fp.clone(),
            operator_key: if operator_key_supplied {
                "supplied"
            } else {
                "created"
            },
            node_key_fingerprint: node_fp.clone(),
            authoring_key_fingerprint: authoring_fp.clone(),
            official_publisher_pinned: OFFICIAL_PUBLISHER_FP.to_string(),
            vault_pubkey_fingerprint: vault_public.fingerprint(),
            bundles_installed: Vec::new(),
            node_profile: opts.node_profile.clone(),
            host_class: opts.host_class.clone(),
            substrate_identity: load_substrate_identity_record(&opts.app_root)?,
            substrate_image_replacement: None,
            offline_limits_replacement: None,
            capacity_amendment: None,
            invalidated_bindings: invalidated_bindings.clone(),
            first_holder_scope_additions: additions.map(|mut shown| {
                shown.needed_by_run = needed_by_run;
                shown
            }),
            registrations_re_pointed: repoints.clone(),
            next_steps: Vec::new(),
        })
    };
    // A run over an initialized node signs a new completion with a key its
    // grant already decides: judge it now, before anything is removed or
    // changed, so a key that holds nothing leaves the node as it was. A first
    // run is judged after genesis writes the grant.
    let early_judged = match (&request_signer, &user_key) {
        (None, Some(key)) if prior.completion_present => {
            match crate::apply_authority::judge_key(&opts.app_root, key, COMPLETION_OPERATION) {
                Ok(judged) => Some(judged),
                // The listed top-up would give the key what this run needs:
                // the run ends on the list, with nothing changed, and the
                // confirmed run applies it and carries on.
                Err(refusal) => match first_holder_scope_additions
                    .as_ref()
                    .and_then(|list| list.adds_the_scope_refused(&refusal))
                {
                    Some(scope) => {
                        let needed = format!(
                            "this run needs `{scope}`, which the listed top-up adds; confirm \
                             it to continue"
                        );
                        return list_only_report(first_holder_scope_additions, Some(needed));
                    }
                    None => return Err(refusal),
                },
            }
        }
        _ => None,
    };
    // Bundles are judged before their copy once the authority log has a head.
    // A first run has none until genesis, which needs the bundles that provide
    // its roles: those install first, unjudged, and are admitted after
    // genesis by their record.
    let log_headed = bundle_judge::log_has_head(&opts.app_root, state_lock, &node_key)?;
    // A node made before the authority log has no entry until a first holder's
    // top-up writes the first. A bare run only shows that top-up's list: it
    // returns the list and changes nothing, and the confirmed run that applies
    // it gives the log its head and judges every bundle. With no top-up to
    // give, nothing can be judged: the first holder runs `ryeos init` again.
    if start == StartKind::Existing && !log_headed {
        if first_holder_scope_additions
            .as_ref()
            .is_none_or(|additions| additions.applied)
        {
            bail!(
                "authority_log_missing: this node is initialized but its authority log holds no \
                 entry and init has nothing to start it with, so no bundle can be judged; \
                 restore the log from a backup or set the node up again from a fresh app root"
            );
        }
        return list_only_report(first_holder_scope_additions, None);
    }
    // On a node with a log, the first holder's installed roles judge every
    // bundle. A role the installed bundles cannot provide holds nothing, so
    // when any cannot be read the bundles that provide roles install first, as
    // on a first run, from the publisher the installed bundle names; the log
    // records that the repair took that path.
    let unreadable_roles = if log_headed {
        bundle_judge::unreadable_roles(
            &opts.app_root,
            &ryeos_node_runtime::identity::NodeIdentity::load(&node_key_path)
                .context("load the node identity to read the grant's roles")?,
            &user_fp,
        )?
    } else {
        Vec::new()
    };
    let first_phase: BTreeSet<String> = match (
        log_headed && unreadable_roles.is_empty(),
        selected_node_profile
            .as_ref()
            .and_then(|profile| profile.genesis_roles.as_ref().map(|roles| (profile, roles))),
    ) {
        (true, _) => BTreeSet::new(),
        (false, Some((profile, roles))) if start != StartKind::Existing || log_headed => {
            let first = bundle_judge::first_phase_bundles(
                &plan,
                &genesis::roles_needed_before_genesis(roles, &profile.policies)?,
            );
            let first = if log_headed {
                bundle_judge::with_registered_bundles(
                    first,
                    &plan,
                    &installed_bundle_names(&opts.app_root)?,
                )
            } else {
                first
            };
            if log_headed {
                if first.is_empty() {
                    bail!(
                        "installed_roles_unreadable: the first holder's roles cannot be read \
                         from the installed bundles ({}) and no bundle of the source provides them",
                        unreadable_roles
                            .iter()
                            .map(|(role, cause)| format!("{role}: {cause}"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    );
                }
                for bundle in bundle_judge::require_same_publisher(&opts.app_root, &plan, &first)? {
                    tracing::warn!(
                        bundle = %bundle,
                        "the installed manifest names no signer, so the repair source's publisher \
                         is checked against the trust store alone"
                    );
                }
            }
            first
        }
        (false, None) if start != StartKind::Existing || log_headed => bail!(
            "profile_genesis_role_missing: the roles the selected node profile names for \
             genesis are needed to judge the bundles, so none is copied"
        ),
        _ => BTreeSet::new(),
    };
    // The role files each bundle changes, computed once before its copy and
    // judged by the one check: before the copy when a judge exists, and at
    // the bundle's act for a first phase installed before genesis.
    let role_changes = std::rc::Rc::new(bundle_judge::RoleChanges::default());
    let installed_root = |name: &str| {
        opts.app_root
            .join(ryeos_engine::AI_DIR)
            .join("bundles")
            .join(name)
    };
    let make_judge = || {
        bundle_judge::Judge::new(
            &opts.app_root,
            state_lock,
            &node_key,
            ryeos_node_runtime::identity::NodeIdentity::load(&node_key_path)
                .context("load the node identity to judge bundles")?,
            &user_fp,
            command_registration.runtime_policy(),
            std::rc::Rc::clone(&role_changes),
        )
    };
    let judge = if log_headed && unreadable_roles.is_empty() {
        Some(make_judge()?)
    } else {
        None
    };
    // Every bundle is judged from its source in one pass, before the completion
    // record is removed and before any copy, so a bundle the grant cannot
    // admit leaves the node as it was. The tree each judgement read is
    // remembered, and the copy refuses a source that changed after it.
    let checked = match &judge {
        Some(judge) => {
            let mut checked = std::collections::BTreeMap::new();
            for name in &plan.install_order {
                let BundleSource::SourceDir(source_path) = &plan
                    .bundles
                    .get(name)
                    .with_context(|| format!("planned bundle {name}"))?
                    .source
                else {
                    bail!("init source-set plan unexpectedly included installed bundle {name}");
                };
                judge
                    .judge_source(source_path)
                    .with_context(|| format!("judge the commands of bundle `{name}`"))?;
                judge.judge_roles(name, &installed_root(name), source_path)?;
                checked.insert(
                    name.clone(),
                    ryeos_app::bundle_transaction::tree_digest(source_path)?,
                );
            }
            Some(checked)
        }
        None => None,
    };
    // This file is the whole-node generation commit point. Remove its prior
    // occupant durably before the first bundle tree or registration changes;
    // a crash anywhere below must leave startup refusing the incomplete
    // generation rather than accepting the preceding completion record.
    invalidate_init_completion(&opts.app_root)?;
    // A replacement selects a new node profile; the identity this node
    // records must name the profile its policy generation now follows. The
    // completion record that binds the identity digest is already removed.
    if opts.substrate_identity.is_none()
        && opts.replace_node_policy_generation
        && selected_node_policy_update.is_some()
    {
        rebind_substrate_node_profile(&opts.app_root, opts.node_profile.as_deref())?;
    }
    // The confirmed image move is recorded here, after the completion record
    // that binds the old identity digest is gone and before the completion is
    // sealed again, so no window exists where a valid completion names a
    // record it does not match.
    let substrate_image_replacement = match &pending_substrate_replacement {
        Some((previous, offered)) => {
            replace_substrate_identity_record(&opts.app_root, offered)?;
            Some(SubstrateImageReplacement {
                previous_image_digest: previous.image_digest.clone(),
                new_image_digest: offered.image_digest.clone(),
            })
        }
        None => None,
    };
    let mut bundles_installed = Vec::new();
    let (first_names, later_names): (Vec<String>, Vec<String>) = plan
        .install_order
        .iter()
        .cloned()
        .partition(|name| first_phase.is_empty() || first_phase.contains(name));
    // Installs `$names`, the `$offset`th and later of the plan's order; each
    // is judged from its source before its copy (unless `$checked` holds the
    // digest of the tree a first pass judged, which the copy must still match)
    // and admitted once in place when `$judge` is given.
    macro_rules! install_bundles {
        ($names:expr, $offset:expr, $judge:expr, $checked:expr) => {
            for (position, name) in $names.iter().enumerate() {
        progress(
                InitPhase::InstallingBundles,
                Some($offset + position),
                Some(plan.install_order.len()),
                Some(name.clone()),
            )?;
            let planned = plan
                .bundles
                .get(name)
                .with_context(|| format!("planned bundle {}", name))?;
            let BundleSource::SourceDir(source_path) = &planned.source else {
                bail!("init source-set plan unexpectedly included installed bundle {name}");
            };
            // The tree a first pass judged, when one did: the copy is checked
            // against it below, on the install's own staging tree.
            let judged_digest = match ($judge, $checked) {
                (Some(_), Some(checked)) => checked.get(name),
                _ => None,
            };
            if let (Some(judge), None) = ($judge, judged_digest) {
                judge
                    .judge_source(source_path)
                    .with_context(|| format!("judge the commands of bundle `{name}`"))?;
            }
            match $judge {
                Some(judge) => judge.judge_roles(name, &installed_root(name), source_path)?,
                None => {
                    role_changes.note(name, &installed_root(name), source_path)?;
                }
            }
            let staged_is_judged = |staging: &Path| -> Result<()> {
                match judged_digest {
                    Some(digest)
                        if &ryeos_app::bundle_transaction::tree_digest(staging)? != digest =>
                    {
                        bail!(
                            "bundle_source_changed: bundle `{name}` changed after its commands \
                             were judged; rerun init"
                        )
                    }
                    _ => Ok(()),
                }
            };
            let target = opts
                .app_root
                .join(ryeos_engine::AI_DIR)
                .join("bundles")
                .join(name);
            let transaction = ryeos_app::bundle_transaction::BundleMutationTransaction::acquire(
                &bundle_registry_lock,
                name,
            )?;
            transaction.reconcile(&node_key)?;
            let registration = bundle_registration_value(&target);
            // Source-set preflight above validates the complete graph before init
            // mutates any installed bundle. Re-verify each completed staging tree
            // against the dependency generations already installed in plan order,
            // so a source mutation racing the copy cannot reach activation.
            let installed_dependency_roots: Vec<PathBuf> = plan
                .install_order
                .iter()
                .filter(|dependency_name| {
                    planned
                        .dependency_closure
                        .contains(dependency_name.as_str())
                })
                .map(|dependency_name| {
                    opts.app_root
                        .join(ryeos_engine::AI_DIR)
                        .join("bundles")
                        .join(dependency_name)
                })
                .collect();

            if target.exists() {
                // Bundle already installed. Registration continues to name the
                // same canonical path, so publish it before the atomic tree
                // exchange; every observable generation remains registered.
                verify_bundle_structure(&target)?;
                crate::bundle_install::replace::replace_dir_atomic(
                    source_path,
                    &target,
                    false,
                    &transaction,
                    registration.clone(),
                    |staging| {
                        staged_is_judged(staging)?;
                        validate_prospective_staging(
                            &opts.app_root,
                            name,
                            staging,
                            &plan,
                            &seed_trust_store,
                            &config_table,
                            &policy_table,
                            &prospective_policy,
                        )?;
                        if opts.skip_preflight {
                            return Ok(());
                        }
                        ryeos_bundle::preflight::preflight_verify_bundle_staging_in_context_with_parse_results(
                            staging,
                            name,
                            &installed_dependency_roots,
                            &opts.app_root,
                            Arc::clone(&isolation),
                            &parse_results,
                        )
                        .with_context(|| {
                            format!(
                                "preflight verification refused completed {} replacement staging tree",
                                name
                            )
                        })
                    },
                    |_| Ok(()),
                )
                .with_context(|| {
                    format!(
                        "atomic replace {}: {} -> {}",
                        name,
                        source_path.display(),
                        target.display()
                    )
                })?;
            } else {
                std::fs::create_dir_all(
                    target
                        .parent()
                        .context("bundle install target has no parent")?,
                )
                .with_context(|| format!("create bundles parent for {}", target.display()))?;
                crate::bundle_install::atomic::install_dir_atomic(
                    source_path,
                    &target,
                    &transaction,
                    registration.clone(),
                    |staging| {
                        staged_is_judged(staging)?;
                        validate_prospective_staging(
                            &opts.app_root,
                            name,
                            staging,
                            &plan,
                            &seed_trust_store,
                            &config_table,
                            &policy_table,
                            &prospective_policy,
                        )?;
                        if opts.skip_preflight {
                            return Ok(());
                        }
                        ryeos_bundle::preflight::preflight_verify_bundle_staging_in_context_with_parse_results(
                            staging,
                            name,
                            &installed_dependency_roots,
                            &opts.app_root,
                            Arc::clone(&isolation),
                            &parse_results,
                        )
                        .with_context(|| {
                            format!(
                                "preflight verification refused completed {} install staging tree",
                                name
                            )
                        })
                    },
                    |_| Ok(()),
                )?;
            }
            transaction.commit_present(&node_key)?;
            if let Some(judge) = $judge {
                judge.admit(&BTreeSet::from([name.clone()]))?;
            }

            bundles_installed.push(name.clone());
                }
        };
    }
    install_bundles!(first_names, 0, judge.as_ref(), checked.as_ref());
    if selected_node_profile.is_some() {
        let desired = plan.bundles.keys().cloned().collect::<BTreeSet<_>>();
        for name in installed_bundle_names(&opts.app_root)? {
            if desired.contains(&name) {
                continue;
            }
            let transaction = ryeos_app::bundle_transaction::BundleMutationTransaction::acquire(
                &bundle_registry_lock,
                &name,
            )?;
            transaction.reconcile(&node_key)?;
            transaction.begin_remove()?;
            transaction.commit_absent()?;
        }
    }

    // ── 8. Vault X25519 keypair ──
    progress(InitPhase::InitializingVault, None, None, None)?;
    let vault_dir = opts
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault");
    fs::create_dir_all(&vault_dir)
        .with_context(|| format!("create vault dir {}", vault_dir.display()))?;
    let vault_secret_path = vault_dir.join("private_key.pem");
    let vault_public_path = vault_dir.join("public_key.pem");
    let vault_sk = lillux::with_exclusive_file_lock(&vault_secret_path, || {
        match fs::symlink_metadata(&vault_secret_path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                bail!(
                    "refusing unsafe vault key path {}",
                    vault_secret_path.display()
                )
            }
            Ok(_) => lillux::vault::read_secret_key(&vault_secret_path)
                .with_context(|| format!("load vault key {}", vault_secret_path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let sk = lillux::vault::VaultSecretKey::generate();
                lillux::vault::write_secret_key(&vault_secret_path, &sk)
                    .with_context(|| format!("write vault key {}", vault_secret_path.display()))?;
                Ok(sk)
            }
            Err(error) => Err(error)
                .with_context(|| format!("inspect vault key {}", vault_secret_path.display())),
        }
    })
    .with_context(|| format!("initialize vault key {}", vault_secret_path.display()))?;
    if let Ok(metadata) = fs::symlink_metadata(&vault_public_path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        bail!(
            "refusing unsafe vault public key path {}",
            vault_public_path.display()
        );
    }
    lillux::vault::write_public_key(&vault_public_path, &vault_sk.public_key())
        .with_context(|| format!("write vault pubkey {}", vault_public_path.display()))?;

    // ── 8b. Node-owned default policies ──
    materialize_node_derived_views(
        &opts.app_root,
        &ryeos_bundle::manifest::compose_sync_include_for_roots(
            &prospective_roots,
            &seed_trust_store,
        )
        .context("compose the node's sync_include table from the bundles being installed")?,
    )?;
    // The issuance is amended before the generation that needs it is
    // published, as `policy-apply native_capacity` orders it; the completion
    // sealed below then binds the amended issuance.
    let capacity_amendment = if capacity_amendment_due {
        let grant_digest;
        let signer = match (request_signer, &user_key) {
            (Some(signer), _) => signer,
            (None, Some(key)) => {
                grant_digest =
                    crate::apply_authority::judge_key(&opts.app_root, key, AMENDMENT_OPERATION)?;
                crate::apply_authority::DocumentSigner::Key(&grant_digest)
            }
            (None, None) => unreachable!("the operator key was loaded"),
        };
        Some(
            crate::native_capacity::amend_capacity_policy(
                crate::native_capacity::CapacityPolicyAmendmentRequest {
                    app_root: &opts.app_root,
                    state_lock,
                    signer,
                    policy: prospective_capacity_policy,
                    reason: &format!(
                        "node policy generation {} (replacement)",
                        prospective_policy.generation_digest()
                    ),
                    command: "node policy generation replacement",
                },
            )
            .context("amend the capacity issuance to the replacement's native_capacity policy")?,
        )
    } else {
        None
    };
    if let Some(update) = selected_node_policy_update.as_ref() {
        let identity = ryeos_node_runtime::identity::NodeIdentity::load(&node_key_path)
            .context("load node identity for policy-set bootstrap")?;
        match authority {
            InitAuthority::RequestAct(_, publish) => {
                let staged = ryeos_node_runtime::node_policy::generation::stage_policy_update(
                    &opts.app_root,
                    update,
                    &identity,
                    &seed_trust_store,
                    state_lock,
                )
                .context("stage selected node policy generation")?;
                publish(staged.path()).context("publish selected node policy generation")?;
            }
            _ => {
                ryeos_node_runtime::node_policy::generation::publish_policy_update(
                    &opts.app_root,
                    update,
                    &identity,
                    &seed_trust_store,
                    state_lock,
                )
                .context("materialize selected node policy generation")?;
            }
        }
    }
    // The generation now follows the selected profile as it was read above;
    // record which profile and which bytes, so a later upgrade can tell when
    // the shipped profile has changed since.
    if let (Some(name), Some(digest)) = (
        opts.node_profile.as_deref(),
        selected_profile_digest.as_deref(),
    ) {
        write_policy_profile_identity(&opts.app_root, &node_key, name, digest)
            .context("record the node profile the policy generation follows")?;
    }

    // ── 9. Post-init trust verification ──
    progress(InitPhase::Finalizing, None, None, None)?;
    let post_trust =
        TrustStore::load_node_registry(&opts.app_root).context("load post-init trust store")?;
    let registry_dir = ryeos_engine::trust::signers_dir(&opts.app_root);
    if !post_trust.is_trusted(OFFICIAL_PUBLISHER_FP) {
        bail!(
            "post-init self-check failed: official publisher key {} is \
             not in the loaded trust store — registry at {}",
            OFFICIAL_PUBLISHER_FP,
            registry_dir.display()
        );
    }
    if !post_trust.is_trusted(&user_fp) {
        bail!(
            "post-init self-check failed: user key {} not loadable — \
             registry at {}",
            user_fp,
            registry_dir.display()
        );
    }
    if !post_trust.is_trusted(&node_fp) {
        bail!(
            "post-init self-check failed: node key {} not loadable — \
             registry at {}",
            node_fp,
            registry_dir.display()
        );
    }

    // ── 9. The caller roles the profile names are installed ──
    if let Some(profile) = selected_node_profile.as_ref() {
        genesis::require_caller_roles_installed(&opts.app_root, &profile.policies)?;
    }

    // ── 9a. Genesis ──
    // Only a first initialization of a profile writes the node's genesis and
    // the grants it names; the bundles holding the named role items are
    // installed by now. A run over an initialized node writes no grant: a
    // grant lost there is recovered by another holder's act or a new node.
    if start != StartKind::Existing
        && let Some(profile) = selected_node_profile.as_ref()
    {
        genesis::write_first_genesis(genesis::FirstGenesis {
            app_root: &opts.app_root,
            roles: profile.genesis_roles.as_ref(),
            trust: &post_trust,
            node_key: &node_key,
            holder_key: &user_vk,
            holder_custody,
            extra_holders: &extra_holders,
            state_lock,
            log_retention: genesis::profile_log_retention(&profile.policies)?,
        })?;
    }

    // The bundles after the first phase are judged by the grant genesis just
    // wrote, each before its copy and admitted once in place; then the first
    // phase's own commands are admitted by their record.
    if !first_phase.is_empty() {
        let later = make_judge()?;
        install_bundles!(
            later_names,
            first_names.len(),
            Some(&later),
            None::<&std::collections::BTreeMap<String, String>>
        );
        // A repair names why it took the first phase in each admission.
        let repair =
            (!unreadable_roles.is_empty()).then(|| bundle_judge::repair_note(&unreadable_roles));
        later.admit_noting(&first_phase, repair.as_ref())?;
    }
    drop(bundle_registry_lock);
    // Reported in the plan's order, whichever phase installed a bundle.
    bundles_installed.sort_by_key(|name| plan.install_order.iter().position(|n| n == name));

    let vault_pubkey_fingerprint = vault_sk.public_key().fingerprint();
    let capacity_issuance = crate::native_capacity::prepare_initial_capacity_binding(
        &opts.app_root,
        state_lock,
        user_key.as_ref(),
        crate::native_capacity::FreshNodeIdentity {
            // A resume reuses the keys the failed first run made and finds the
            // state it wrote; no issuance was ever written, which the resume
            // test proved before anything was changed.
            node_key_created: node_key_created || resuming,
            completion_absent: !prior.completion_present,
            prior_state_absent: !prior.identity_state_present || resuming,
        },
        &node_fp,
        prospective_capacity_policy,
    )?;
    // The profile the owner chose fills the limits; an init that selects none
    // keeps what the node already records, which is nothing on a first init.
    let init_limits = chosen_offline_limits(
        selected_node_profile
            .as_ref()
            .and_then(|profile| profile.offline_limits),
        previous_offline_limits,
    );
    // A profile's limits replace differing sealed ones only by this explicit
    // choice, and the report names each old and new value.
    let offline_limits_replacement = match (previous_offline_limits, init_limits) {
        (Some(previous), Some(new)) if previous != new => {
            tracing::info!(
                ?previous,
                ?new,
                "the chosen profile replaces the recorded offline limits"
            );
            Some(OfflineLimitsReplacement { previous, new })
        }
        _ => None,
    };
    // Genesis is written above, so a first init's completion is judged
    // against the genesis grant this run wrote.
    let grant_digest;
    let signer = match (request_signer, &user_key) {
        (Some(signer), _) => signer,
        (None, Some(key)) => {
            grant_digest = match early_judged {
                Some(judged) => judged,
                None => {
                    crate::apply_authority::judge_key(&opts.app_root, key, COMPLETION_OPERATION)?
                }
            };
            crate::apply_authority::DocumentSigner::Key(&grant_digest)
        }
        (None, None) => unreachable!("the operator key was loaded"),
    };
    write_init_completion(
        &opts.app_root,
        signer,
        &user_fp,
        &node_fp,
        &vault_pubkey_fingerprint,
        prospective_policy.generation_digest(),
        capacity_issuance.binding(),
        init_limits,
        None,
    )
    .map_err(|error| capacity_issuance.retain_error(error))?;
    // The node is initialized; the journal records from which profile. A
    // journal that cannot be written is reported, never a failed init.
    let journaled = ryeos_node_runtime::identity::NodeIdentity::load(&node_key_path)
        .map_err(|error| format!("{error:#}"))
        .and_then(|identity| {
            crate::node_journal::NodeJournal::for_app_root(&opts.app_root, identity)
                .record_initialized(opts.node_profile.as_deref().unwrap_or("none"))
                .map_err(|error| error.to_string())
        });
    if let Err(error) = journaled {
        tracing::warn!(error = %error, "the node journal did not record this initialization");
    }
    let next_steps = Vec::new();

    Ok(InitReport {
        app_root: opts.app_root.clone(),
        user_key_fingerprint: user_fp,
        operator_key: if operator_key_supplied {
            "supplied"
        } else {
            "created"
        },
        node_key_fingerprint: node_fp,
        authoring_key_fingerprint: authoring_fp,
        official_publisher_pinned: OFFICIAL_PUBLISHER_FP.to_string(),
        vault_pubkey_fingerprint,
        bundles_installed,
        node_profile: opts.node_profile.clone(),
        host_class: opts.host_class.clone(),
        substrate_identity: load_substrate_identity_record(&opts.app_root)?,
        substrate_image_replacement,
        offline_limits_replacement,
        capacity_amendment,
        invalidated_bindings,
        first_holder_scope_additions,
        registrations_re_pointed: repoints,
        next_steps,
    })
}

/// The installed bindings an initialization's bundle set strands, admitted
/// only when the operator named each one. The prospective set is the source
/// plan, plus, when no profile selects the exact inventory, the installed
/// bundles the plan leaves in place.
fn check_replacement_bindings(
    app_root: &Path,
    plan: &ryeos_bundle::plan::BundlePlan,
    profile_selects_inventory: bool,
    prospective_config: &ryeos_app::node_config::NodeConfigSnapshot,
    trust_store: &TrustStore,
    invalidate: &[ryeos_app::node_config::coherence::BindingRef],
) -> Result<Vec<ryeos_app::node_config::coherence::BindingRef>> {
    if !ryeos_app::node_config::coherence::has_pinning_bindings(prospective_config)
        && invalidate.is_empty()
    {
        return Ok(Vec::new());
    }
    let bundles_dir = app_root.join(ryeos_engine::AI_DIR).join("bundles");
    let current: Vec<(String, PathBuf)> = installed_bundle_names(app_root)?
        .into_iter()
        .map(|name| {
            let root = bundles_dir.join(&name);
            (name, root)
        })
        .collect();
    let mut prospective: Vec<(String, PathBuf)> = plan
        .bundles
        .iter()
        .map(|(name, bundle)| (name.clone(), bundle.source.root_path().clone()))
        .collect();
    if !profile_selects_inventory {
        prospective.extend(
            current
                .iter()
                .filter(|(name, _)| !plan.bundles.contains_key(name))
                .cloned(),
        );
    }
    ryeos_app::node_config::coherence::check_bundle_replacement(
        prospective_config,
        &current,
        &prospective,
        trust_store,
        invalidate,
    )
}

/// Whether the operator-signed capacity issuance exists. Its absence on an
/// existing node is refused later, where the issuance is bound.
fn capacity_issuance_present(app_root: &Path) -> Result<bool> {
    let path = app_root.join(".ryeos/config/onboarding/native-capacity-issuance.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn init_completion_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("config/onboarding/init-completion.json")
}

/// The record that this node's own initialization transaction is open: it is
/// written before the completion record is removed and removed once the new
/// completion is published. A node that holds it is mid-replacement, not a
/// root a failed first initialization left, so a re-run continues it.
fn init_transaction_marker_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/init-transaction-open")
}

fn invalidate_init_completion(app_root: &Path) -> Result<()> {
    let marker = init_transaction_marker_path(app_root);
    lillux::atomic_write(&marker, b"open\n").map_err(|error| {
        anyhow!(
            "record the open init transaction {}: {error}",
            marker.display()
        )
    })?;
    let path = init_completion_path(app_root);
    lillux::remove_file_durable(&path).map_err(|error| {
        anyhow!(
            "invalidate init completion {} before node-generation mutation: {error}",
            path.display()
        )
    })
}

pub(crate) fn registration_digests(app_root: &Path) -> Result<BTreeMap<String, String>> {
    let directory = app_root.join(ryeos_engine::AI_DIR).join("node/bundles");
    let paths = lillux::collect_regular_files_no_follow(&directory, false)?
        .ok_or_else(|| anyhow!("bundle registration directory is absent"))?;
    let mut digests = BTreeMap::new();
    for path in paths {
        if !matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yaml" | "yml")
        ) {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|name| name.to_str())
            .ok_or_else(|| anyhow!("bundle registration filename is not UTF-8"))?
            .to_string();
        if !is_valid_bundle_name(&name) {
            bail!("bundle registration name is invalid: {name}");
        }
        let bytes = lillux::read_regular_file_bounded_no_follow(&path, 1024 * 1024)?;
        digests.insert(name, lillux::sha256_hex(&bytes));
    }
    if digests.is_empty() {
        bail!("no bundle registrations are present");
    }
    Ok(digests)
}

/// The names of the bundles installed under `app_root`.
pub fn installed_bundle_names(app_root: &Path) -> Result<BTreeSet<String>> {
    const MAX_INSTALLED_BUNDLES: usize = 256;
    const MAX_INSTALLED_BUNDLE_ROOT_ENTRIES: usize = MAX_INSTALLED_BUNDLES * 2;
    let mut names = BTreeSet::new();
    let registration_directory = app_root.join(ryeos_engine::AI_DIR).join("node/bundles");
    if let Some(directory) = lillux::PinnedDirectory::open(&registration_directory)? {
        for entry in directory.entries_no_follow_bounded(MAX_INSTALLED_BUNDLES)? {
            if entry.entry_type != lillux::secure_fs::PinnedEntryType::Regular {
                bail!("installed bundle registration entry is not a regular file");
            }
            let path = Path::new(&entry.name);
            if path.extension().and_then(|value| value.to_str()) != Some("yaml") {
                bail!("installed bundle registration has an unsupported filename");
            }
            let name = path
                .file_stem()
                .and_then(|value| value.to_str())
                .context("installed bundle registration name is not UTF-8")?;
            if !is_valid_bundle_name(name) {
                bail!("installed bundle registration name is invalid: {name}");
            }
            names.insert(name.to_owned());
        }
    }
    let bundle_directory = app_root.join(ryeos_engine::AI_DIR).join("bundles");
    if let Some(directory) = lillux::PinnedDirectory::open(&bundle_directory)? {
        let mut transaction_locks = 0usize;
        for entry in directory.entries_no_follow_bounded(MAX_INSTALLED_BUNDLE_ROOT_ENTRIES)? {
            let entry_name = entry
                .name
                .to_str()
                .context("installed bundle root entry name is not UTF-8")?;
            if entry.entry_type == lillux::secure_fs::PinnedEntryType::Regular {
                let is_transaction_lock = entry_name
                    .strip_prefix('.')
                    .and_then(|name| name.strip_suffix(".lock"))
                    .is_some_and(is_valid_bundle_name);
                if !is_transaction_lock {
                    bail!("installed bundle root contains unsupported regular entry {entry_name}");
                }
                transaction_locks = transaction_locks.saturating_add(1);
                if transaction_locks > MAX_INSTALLED_BUNDLES {
                    bail!("installed bundle root contains too many transaction locks");
                }
                // Lillux's per-target transaction lock is a lasting
                // coordination anchor named `.<bundle>.lock`. It is not an
                // installed bundle and remains valid after bundle removal.
                continue;
            }
            if entry.entry_type != lillux::secure_fs::PinnedEntryType::Directory {
                bail!("installed bundle root contains an unsupported entry");
            }
            if !is_valid_bundle_name(entry_name) {
                bail!("installed bundle directory name is invalid: {entry_name}");
            }
            names.insert(entry_name.to_owned());
            if names.len() > MAX_INSTALLED_BUNDLES {
                bail!("too many installed bundle directories");
            }
        }
    }
    Ok(names)
}

fn write_init_completion(
    app_root: &Path,
    signer: crate::apply_authority::DocumentSigner<'_>,
    operator_fingerprint: &str,
    node_fingerprint: &str,
    vault_fingerprint: &str,
    policy_generation_digest: &str,
    expected_capacity_account: &crate::native_capacity::NativeCapacityAccountBinding,
    offline_limits: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
    rotation: Option<RotationSeal>,
) -> Result<()> {
    if let Some(limits) = &offline_limits {
        limits.validate()?;
    }
    let substrate_identity = load_substrate_identity_record(app_root)?;
    let trust = TrustStore::load_node_registry(app_root)?;
    let snapshot = ryeos_node_runtime::node_policy::load_snapshot(
        app_root,
        &trust,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    )?;
    if snapshot.generation_digest() != policy_generation_digest {
        bail!("capacity initialization policy changed before completion");
    }
    let capacity_account = crate::native_capacity::load_existing_capacity_binding(
        app_root,
        node_fingerprint,
        snapshot.require::<ryeos_node_runtime::node_policy::sections::native_capacity::NodeNativeCapacityPolicy>()?,
    )?;
    if &capacity_account != expected_capacity_account {
        bail!("capacity issuance changed after initialization preparation");
    }
    let body = InitCompletionBody {
        schema: INIT_COMPLETION_SCHEMA.to_string(),
        operator_fingerprint: operator_fingerprint.to_string(),
        node_fingerprint: node_fingerprint.to_string(),
        vault_fingerprint: vault_fingerprint.to_string(),
        policy_generation_digest: policy_generation_digest.to_string(),
        substrate_identity_digest: substrate_identity.digest()?,
        registration_digests: registration_digests(app_root)?,
        capacity_account,
        offline_limits,
        active_selection_digest: match &rotation {
            Some(seal) => seal.active_selection.clone(),
            None => carried_active_selection_digest(app_root)?,
        },
        authority: signer.authority()?,
        rotation: rotation.map(|seal| seal.record),
        log_started: log_holds_an_entry(app_root, &node_key_for_log(app_root)?),
        previous_completion_digest: None,
    };
    let canonical = lillux::canonical_json(&serde_json::to_value(&body)?)?;
    // A key-signed completion is sealed by the node installing it.
    let node_seal = signer.node_seal(canonical.as_bytes());
    let document = InitCompletionDocument {
        update_proof: None,
        request: signer.request(),
        signature: signer.sign(canonical.as_bytes()),
        node_seal,
        body,
    };
    let bytes = serde_json::to_vec_pretty(&document)?;
    if bytes.len() as u64 > INIT_COMPLETION_MAX_BYTES {
        bail!("init completion record exceeds its size limit");
    }
    let path = init_completion_path(app_root);
    lillux::with_exclusive_file_lock(&path, || {
        // A root completion ends the successor chain before it.
        if let Some(onboarding) = path.parent() {
            completion_chain::end_chain(onboarding)?;
        }
        lillux::atomic_write(&path, &bytes)
            .map_err(|error| anyhow!("write init completion {}: {error}", path.display()))
    })?;
    // The transaction the completion closes is no longer open.
    let marker = init_transaction_marker_path(app_root);
    lillux::remove_file_durable(&marker)
        .map_err(|error| anyhow!("close the init transaction {}: {error}", marker.display()))
}

/// Construct, but do not publish, the exact signed completion bytes for a
/// prospective bundle set.  The caller must derive `registration_digests`
/// from the admitted future registration bytes, not from the live registry.
pub fn prepare_prospective_init_completion(
    signer: &OfflineInitCompletionSigner,
    node_key: &Ed25519SigningKey,
    input: ProspectiveInitCompletionInput,
) -> Result<ProspectiveInitCompletion> {
    if input.registration_digests.is_empty() || input.registration_digests.len() > 256 {
        bail!("prospective init completion requires a bounded nonempty registration set");
    }
    for (name, digest) in &input.registration_digests {
        if !is_valid_bundle_name(name) {
            bail!("prospective init completion has invalid bundle name {name}");
        }
        require_lower_hex_digest("prospective registration digest", digest)?;
    }
    for (label, digest) in [
        ("node fingerprint", &input.node_fingerprint),
        ("vault fingerprint", &input.vault_fingerprint),
        ("policy generation digest", &input.policy_generation_digest),
    ] {
        require_lower_hex_digest(label, digest)?;
    }
    let substrate_identity = load_substrate_identity_record_from_input(&input)?;
    input
        .capacity_account
        .require_node(&input.node_fingerprint)?;
    let body = InitCompletionBody {
        schema: INIT_COMPLETION_SCHEMA.to_owned(),
        operator_fingerprint: signer.fingerprint(),
        node_fingerprint: input.node_fingerprint,
        vault_fingerprint: input.vault_fingerprint,
        policy_generation_digest: input.policy_generation_digest,
        substrate_identity_digest: substrate_identity.digest()?,
        registration_digests: input.registration_digests,
        capacity_account: input.capacity_account,
        offline_limits: input.offline_limits,
        authority: crate::apply_authority::Authority::Key {
            key_fingerprint: signer.fingerprint(),
            grant_digest: input.grant_digest,
        },
        active_selection_digest: input.active_selection_digest,
        rotation: None,
        // Built only over a node whose completion verified, so its log holds
        // the signer's grant.
        log_started: true,
        previous_completion_digest: None,
    };
    let canonical = lillux::canonical_json(&serde_json::to_value(&body)?)?;
    let signature = signer.signing_key.sign(canonical.as_bytes());
    let node_seal = node_seal_for(&body.authority, node_key, canonical.as_bytes());
    let document = InitCompletionDocument {
        update_proof: None,
        body,
        request: None,
        signature: format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(signature.as_bytes())
        ),
        node_seal,
    };
    let bytes = serde_json::to_vec_pretty(&document)?;
    if bytes.len() as u64 > INIT_COMPLETION_MAX_BYTES {
        bail!("prospective init completion exceeds its size limit");
    }
    Ok(ProspectiveInitCompletion {
        document_hash: lillux::sha256_hex(&bytes),
        bytes,
    })
}

fn load_substrate_identity_record_from_input(
    input: &ProspectiveInitCompletionInput,
) -> Result<SubstrateIdentity> {
    input
        .substrate_identity
        .clone()
        .context("prospective init completion requires the verified persisted substrate identity")
}

/// Derive the future whole-registry digest map from the exact action manifest
/// and sign it with `judged`, the key whose grant was judged for
/// [`BUNDLE_SET_COMPLETION_OPERATION`] once, before the update signed its
/// selection. Nothing is judged again here.
pub fn prepare_bundle_set_init_completion(
    app_root: &Path,
    judged: &crate::apply_authority::JudgedKey<'_>,
    node_fingerprint: String,
    vault_fingerprint: String,
    policy_generation_digest: String,
    actions: &[ryeos_app::bundle_set_transaction::PreparedBundleSetAction],
    active_selection_digest: String,
) -> Result<ProspectiveInitCompletion> {
    if actions.is_empty() || actions.len() > 256 {
        bail!("prospective init completion requires a bounded nonempty action set");
    }
    let mut future = registration_digests(app_root)?;
    let mut names = BTreeSet::new();
    for action in actions {
        if !names.insert(action.bundle_name.as_str()) {
            bail!("prospective bundle-set actions repeat a bundle name");
        }
        let incumbent = future.get(&action.bundle_name).map(String::as_str);
        if incumbent != action.old_registration_digest.as_deref() {
            bail!(
                "prospective registration predecessor disagrees for {}",
                action.bundle_name
            );
        }
        match &action.new_registration_digest {
            Some(digest) => {
                require_lower_hex_digest("prospective registration digest", digest)?;
                future.insert(action.bundle_name.clone(), digest.clone());
            }
            None => {
                future.remove(&action.bundle_name);
            }
        }
    }
    let verified = verify_init_completion(app_root)?
        .context("prospective bundle completion requires original verified capacity issuance")?;
    let grant_digest = judged.grant_digest().to_owned();
    let signer = OfflineInitCompletionSigner {
        signing_key: judged.key().clone(),
    };
    prepare_prospective_init_completion(
        &signer,
        &load_node_signing_key(app_root)?,
        ProspectiveInitCompletionInput {
            node_fingerprint,
            vault_fingerprint,
            policy_generation_digest,
            registration_digests: future,
            substrate_identity: Some(load_verified_substrate_identity(app_root)?),
            capacity_account: verified.capacity_account,
            offline_limits: verified.offline_limits,
            grant_digest,
            active_selection_digest: Some(active_selection_digest),
        },
    )
}

fn require_lower_hex_digest(label: &str, value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} must be a lowercase SHA-256 digest");
    }
    Ok(())
}

/// Reseal the completion over the node's current state. `signer` is the
/// operator's own key in the operator's process, or the node key under the
/// operator-signed request that authorized the change (or the node key alone
/// for a delegated signer's offline request). `operator` names the
/// operator the completion records; absent, it is the configured operator.
pub(crate) fn seal_current_init_completion(
    app_root: &Path,
    expected_policy_generation_digest: Option<&str>,
    signer: crate::apply_authority::DocumentSigner<'_>,
    operator: Option<&str>,
) -> Result<()> {
    let limits = sealed_offline_limits(app_root)?;
    seal_current_init_completion_with_limits(
        app_root,
        expected_policy_generation_digest,
        signer,
        operator,
        limits,
    )
}

/// [`seal_current_init_completion`] recording `offline_limits` instead of the
/// previous completion's.
pub(crate) fn seal_current_init_completion_with_limits(
    app_root: &Path,
    expected_policy_generation_digest: Option<&str>,
    signer: crate::apply_authority::DocumentSigner<'_>,
    operator: Option<&str>,
    offline_limits: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
) -> Result<()> {
    seal_completion(
        app_root,
        expected_policy_generation_digest,
        signer,
        operator,
        offline_limits,
        None,
    )
}

/// The completion a key rotation reseals, naming the new operator and
/// recording the rotation's position in the authority log.
pub(crate) fn seal_rotation_completion(
    app_root: &Path,
    signer: crate::apply_authority::DocumentSigner<'_>,
    new_operator: &str,
    rotation: RotationSeal,
) -> Result<()> {
    let limits = rotation.limits;
    seal_completion(
        app_root,
        None,
        signer,
        Some(new_operator),
        limits,
        Some(rotation),
    )
}

/// What a rotation's reseal records beside the new operator: where the log
/// holds the rotation, and what the completion in force carried. The
/// completion in force is read before the rotation moves the grant that signed
/// it, since a read verifies the signer's grant.
pub(crate) struct RotationSeal {
    record: root_judgement::RotationRecord,
    limits: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
    active_selection: Option<String>,
}

impl RotationSeal {
    /// The facts the completion in force carries.
    pub(crate) fn carried(
        app_root: &Path,
        request_digest: &str,
    ) -> Result<(
        Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
        Option<String>,
    )> {
        Ok((
            sealed_limits(read_sealed_completion_resuming(
                app_root,
                Some(request_digest),
            )?)?,
            read_sealed_completion_resuming(app_root, Some(request_digest))?
                .and_then(|sealed| sealed.document.body.active_selection_digest),
        ))
    }

    pub(crate) fn new(
        carried: (
            Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
            Option<String>,
        ),
        record: root_judgement::RotationRecord,
    ) -> Self {
        Self {
            record,
            limits: carried.0,
            active_selection: carried.1,
        }
    }
}

/// Whether the node's authority log holds any entry. A log that does not
/// read counts as holding one, so nothing is waived over it.
fn log_holds_an_entry(app_root: &Path, node_key: &lillux::crypto::PublicKey) -> bool {
    ryeos_node_runtime::authority_log::AuthorityLog::open_read(app_root, node_key)
        .map_or(true, |log| !log.entries().is_empty())
}

fn node_key_for_log(app_root: &Path) -> Result<lillux::crypto::PublicKey> {
    ryeos_engine::trust::load_node_verifying_key(app_root)
        .context("load the pinned node key to look at the authority log")
}

fn seal_completion(
    app_root: &Path,
    expected_policy_generation_digest: Option<&str>,
    signer: crate::apply_authority::DocumentSigner<'_>,
    operator: Option<&str>,
    offline_limits: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
    rotation: Option<RotationSeal>,
) -> Result<()> {
    let operator_fingerprint = match (operator, signer) {
        (Some(named), _) => named.to_owned(),
        (None, crate::apply_authority::DocumentSigner::Key(judged)) => {
            compute_fingerprint(&judged.key().public_key())
        }
        (None, _) => ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)?
            .fingerprint()
            .to_owned(),
    };

    let node_key_path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let node_pem = Zeroizing::new(String::from_utf8(
        lillux::read_regular_file_bounded_no_follow(&node_key_path, 32 * 1024)?,
    )?);
    let node_key = Ed25519SigningKey::from_pkcs8_pem(node_pem.as_str())?;
    let node_fingerprint = compute_fingerprint(&node_key.public_key());

    let vault_path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/vault/public_key.pem");
    let vault_fingerprint = lillux::vault::read_public_key(&vault_path)?.fingerprint();
    let trust_store = TrustStore::load_node_registry(app_root)?;
    let generation = ryeos_node_runtime::node_policy::generation::load_policy_generation(
        app_root,
        &trust_store,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    )?;
    if expected_policy_generation_digest.is_some_and(|expected| generation.digest() != expected) {
        bail!("published node policy generation differs from the prepared replacement");
    }

    let snapshot = ryeos_node_runtime::node_policy::load_snapshot(
        app_root,
        &trust_store,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    )?;
    let capacity_account = crate::native_capacity::load_existing_capacity_binding(
        app_root,
        &node_fingerprint,
        snapshot.require::<ryeos_node_runtime::node_policy::sections::native_capacity::NodeNativeCapacityPolicy>()?,
    )?;
    write_init_completion(
        app_root,
        signer,
        &operator_fingerprint,
        &node_fingerprint,
        &vault_fingerprint,
        generation.digest(),
        &capacity_account,
        offline_limits,
        rotation,
    )
}

/// The node's own signing key, read from its volume.
fn load_node_signing_key(app_root: &Path) -> Result<Ed25519SigningKey> {
    let path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let pem = Zeroizing::new(String::from_utf8(
        lillux::read_regular_file_bounded_no_follow(&path, 32 * 1024)?,
    )?);
    Ed25519SigningKey::from_pkcs8_pem(pem.as_str())
}

/// Advance the whole-init commit point after a stopped-node policy update.
///
/// Policy publication is already fail-closed: after its generation digest
/// changes, the preceding completion record no longer validates. This final
/// write is the commit point that makes the newly published generation
/// startable. Re-running the same policy update repairs a crash in that gap.
/// `signer` is what vouches for the update: the node key under the
/// operator-signed request that asked for it.
pub fn seal_init_completion_after_policy_update(
    app_root: &Path,
    expected_policy_generation_digest: &str,
    state_lock: &ryeos_node_runtime::state_lock::StateLock,
    signer: crate::apply_authority::DocumentSigner<'_>,
) -> Result<()> {
    state_lock
        .ensure_protects_app_root(app_root)
        .context("init-completion publication requires this app root's state lock")?;
    seal_current_init_completion(
        app_root,
        Some(expected_policy_generation_digest),
        signer,
        None,
    )
}

/// Advance the whole-init commit point after a stopped-node bundle
/// registration change.
///
/// The completion record pins the digest of every bundle registration, so a
/// bundle install or removal invalidates it the moment the registration set
/// changes; nothing stopped-node can run against the node, and the daemon
/// cannot boot, until a new record is sealed. Sealing here, under the same
/// state lock the mutation held, makes the new registration set startable.
/// A crash between the mutation and this seal leaves the node refusing until
/// the same operation is re-run, which reseals it.
///
/// `signer` is who made the change: the installing holder's own judged key
/// (a stopped-node `bundle/install` or `bundle/remove`), or the node key under
/// the signed offline request that asked for it (a staged apply or a
/// replace). A stopped-node service never reseals under the node key alone.
pub fn seal_completion_after_bundle_change(
    app_root: &Path,
    state_lock: &ryeos_node_runtime::state_lock::StateLockLease,
    signer: crate::apply_authority::DocumentSigner<'_>,
) -> Result<()> {
    state_lock
        .ensure_protects_app_root(app_root)
        .context("init-completion publication requires this app root's state lock")?;
    seal_current_init_completion(app_root, None, signer, None)
}

/// Seal the exact initialized state authored by an integration-test fixture.
///
/// This is deliberately available only when the `test-support` feature is
/// selected. Fixtures build the same keys, policy generation, and bundle
/// registrations as `run_init`, but must finish planting test-only bundles
/// before the registration set can be signed as one complete transaction.
/// The fixture must supply a fresh temporary node for first issuance; resealing
/// preserves the existing capacity binding and never recreates a lost one.
#[cfg(feature = "test-support")]
pub fn seal_test_fixture_init_completion(
    app_root: &Path,
    operator_key: &Ed25519SigningKey,
) -> Result<()> {
    use std::ffi::OsStr;

    let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(app_root),
    )?;
    state_lock.ensure_protects_app_root(app_root)?;
    let config = lillux::PinnedDirectory::open(&app_root.join(ryeos_engine::AI_DIR))?
        .context("test fixture app state is absent")?
        .open_or_create_child(OsStr::new("config"), 0o700)?;
    let onboarding = config.open_or_create_child(OsStr::new("onboarding"), 0o700)?;
    // An earlier completion is evidence of an existing fixture incarnation.
    // Absence of its issuance must refuse through the real issuer, not turn a
    // test reseal into a reset of cumulative consumption.
    let first_completion = onboarding
        .open_pinned_regular(OsStr::new("init-completion.json"), false)?
        .is_none();
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &app_root
            .join(ryeos_engine::AI_DIR)
            .join("node/identity/private_key.pem"),
    )?;
    let trust = TrustStore::load_node_registry(app_root)?;
    let snapshot = ryeos_node_runtime::node_policy::load_snapshot(
        app_root,
        &trust,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    )?;
    // Fixture-only issuance uses the same authenticated policy, actual files,
    // signed operator binding and retained failure owner as real initialization.
    // This code is absent without test-support; production still requires the
    // actual operator-creation result from its stopped-node ceremony.
    let issuance = crate::native_capacity::prepare_initial_capacity_binding(
        app_root,
        &state_lock,
        Some(operator_key),
        crate::native_capacity::FreshNodeIdentity {
            node_key_created: first_completion,
            completion_absent: first_completion,
            prior_state_absent: first_completion,
        },
        node.fingerprint(),
        snapshot.require::<ryeos_node_runtime::node_policy::sections::native_capacity::NodeNativeCapacityPolicy>()?,
    )?;
    // A fixture node has no profile to name limits; it records the ones a
    // test needs unless an earlier completion already records some.
    let offline_limits = match sealed_offline_limits(app_root).ok().flatten() {
        Some(limits) => limits,
        None => ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 16,
            max_request_lifetime_secs: 24 * 60 * 60,
            default_request_lifetime_secs: 60 * 60,
        },
    };
    let judged = crate::apply_authority::judge_key(app_root, operator_key, COMPLETION_OPERATION)?;
    seal_current_init_completion_with_limits(
        app_root,
        Some(snapshot.generation_digest()),
        crate::apply_authority::DocumentSigner::Key(&judged),
        None,
        Some(offline_limits),
    )
    .map_err(|error| issuance.retain_error(error))
}

/// The active-selection digest the completion on disk records, read without
/// judging the completion, as a reseal carries it forward.
fn carried_active_selection_digest(app_root: &Path) -> Result<Option<String>> {
    Ok(read_sealed_completion(app_root)?
        .and_then(|sealed| sealed.document.body.active_selection_digest))
}

/// The active-selection digest the node's verified completion pins; `None`
/// when the node has no completion or pins none.
pub fn pinned_active_selection_digest(app_root: &Path) -> Result<Option<String>> {
    Ok(verify_init_completion(app_root)?.and_then(|report| report.active_selection_digest))
}

pub fn verify_init_completion(app_root: &Path) -> Result<Option<InitCompletionReport>> {
    verify_init_completion_checking_capacity(app_root, true)
}

/// Everything [`verify_init_completion`] verifies except that the capacity
/// account sits where its binding says. The operator's re-anchor command
/// needs the signed completion of a node whose data moved to another
/// filesystem, to decide what to re-anchor; nothing else may call it.
pub(crate) fn verify_init_completion_before_capacity_install(
    app_root: &Path,
) -> Result<Option<InitCompletionReport>> {
    verify_init_completion_checking_capacity(app_root, false)
}

/// A completion document whose integrity is proven and nothing else: read
/// without following links within its size bound, of the current schema,
/// signed by this node's pinned operator (or by the node under that
/// operator's request), and for this node's identity. Whether the node's live
/// registrations, policy generation, substrate or capacity still match what
/// it records is [`verify_init_completion`]'s question, not this one's.
struct SealedCompletion {
    document: InitCompletionDocument,
    trust_store: TrustStore,
    bytes: Vec<u8>,
}

fn read_sealed_completion(app_root: &Path) -> Result<Option<SealedCompletion>> {
    read_sealed_completion_resuming(app_root, None)
}

fn read_sealed_completion_resuming(
    app_root: &Path,
    resuming: Option<&str>,
) -> Result<Option<SealedCompletion>> {
    read_sealed_completion_judged(app_root, resuming, false)
}

/// [`read_sealed_completion`] for a rotation that is finishing the request
/// `resuming`: a key root whose key that rotation retired is judged by the
/// rotation's own entry in the log, once its grant is gone. `before_log`
/// waives that the signer's grant is in the authority log, and only for a
/// completion from before the node's log began, over a log that holds no
/// entry.
fn read_sealed_completion_judged(
    app_root: &Path,
    resuming: Option<&str>,
    before_log: bool,
) -> Result<Option<SealedCompletion>> {
    let path = init_completion_path(app_root);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("unsafe init completion record at {}", path.display())
        }
        Ok(metadata) if metadata.len() > INIT_COMPLETION_MAX_BYTES => {
            bail!("init completion record exceeds its size limit")
        }
        Ok(_) => {}
    }
    let bytes = lillux::read_regular_file_bounded_no_follow(&path, INIT_COMPLETION_MAX_BYTES)?;
    refuse_old_completion(&bytes)?;
    let document: InitCompletionDocument = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse init completion {}", path.display()))?;
    if document.body.schema != INIT_COMPLETION_SCHEMA {
        bail!("unsupported init completion schema");
    }
    let trust_store = TrustStore::load_node_registry(app_root)
        .context("load the node trust store for init-completion verification")?;
    let canonical = lillux::canonical_json(&serde_json::to_value(&document.body)?)?;
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .context("load the pinned node key for init-completion verification")?;
    let log_empty = !log_holds_an_entry(app_root, &node_key);
    if before_log && document.body.log_started && log_empty {
        bail!(
            "authority_log_missing: this node's completion records that its authority log held \
             entries, and the log holds none; restore the log from a backup or set the node up \
             again from a fresh app root"
        );
    }
    let logged = !(before_log && !document.body.log_started && log_empty);
    // The signer was judged when the completion was made. Here only which
    // key signed it is asked, from the signer's grant and the authority log,
    // so a key retired since still verifies what it signed.
    if document.body.previous_completion_digest.is_none() {
        // A root a key signed is trusted only with the node's seal: the node
        // writes it when it installs the completion.
        require_node_seal(
            &document.body.authority,
            document.node_seal.as_deref(),
            &node_key,
            canonical.as_bytes(),
        )?;
        ensure!(
            document.update_proof.is_none(),
            "a root completion cannot carry an update proof"
        );
        let signer = root_judgement::root_signer(
            app_root,
            &node_key,
            &document.body.authority,
            document.request.as_ref(),
            document.body.rotation.as_ref(),
            resuming,
            logged,
        )?;
        let signer_lookup = |_: &str| signer.clone().context("the node alone signed this root");
        crate::apply_authority::verify(
            canonical.as_bytes(),
            &document.signature,
            &document.body.authority,
            document.request.as_ref(),
            &crate::apply_authority::Acceptance {
                node_key: &node_key,
                operator_key: &signer_lookup,
                operations: COMPLETION_OPERATIONS,
                allow_node_alone: true,
                claimed_operator: &document.body.operator_fingerprint,
            },
        )
        .context("verify init completion signature")?;
    } else {
        completion_chain::verify_head_chain(
            app_root,
            &path,
            &bytes,
            &node_key,
            COMPLETION_OPERATIONS,
            resuming,
            logged,
        )?;
    }

    let node_identity_path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/public-identity.json");
    let node_identity =
        ryeos_node_runtime::identity::NodeIdentity::load_public_identity(&node_identity_path)
            .context("load pinned public node identity for init-completion verification")?;
    if node_identity.verified_fingerprint()? != document.body.node_fingerprint {
        bail!("init completion node fingerprint does not match the current key");
    }
    Ok(Some(SealedCompletion {
        document,
        trust_store,
        bytes,
    }))
}

/// The limits a new completion carries: the chosen profile's, else what the
/// node recorded before this init changed anything (step 7 removes the
/// completion on every init, so a later read finds nothing).
fn chosen_offline_limits(
    profile: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
    previous: Option<ryeos_node_runtime::offline_limits::OfflineLimits>,
) -> Option<ryeos_node_runtime::offline_limits::OfflineLimits> {
    profile.or(previous)
}

/// The offline limits the node's init completion records, read from a
/// document whose integrity is proven and whose live-state match is not
/// asked. A node whose policy, bundles or capacity have drifted from the
/// record still has limits: the operations that repair that drift are offline
/// requests judged by them. `None` is a node that has no completion or whose
/// completion records none.
pub fn sealed_offline_limits(
    app_root: &Path,
) -> Result<Option<ryeos_node_runtime::offline_limits::OfflineLimits>> {
    sealed_limits(read_sealed_completion(app_root)?)
}

fn sealed_limits(
    sealed: Option<SealedCompletion>,
) -> Result<Option<ryeos_node_runtime::offline_limits::OfflineLimits>> {
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    if let Some(limits) = &sealed.document.body.offline_limits {
        limits.validate()?;
    }
    Ok(sealed.document.body.offline_limits)
}

fn verify_init_completion_checking_capacity(
    app_root: &Path,
    require_capacity_installed: bool,
) -> Result<Option<InitCompletionReport>> {
    let Some(SealedCompletion {
        document,
        trust_store,
        bytes,
    }) = read_sealed_completion(app_root)?
    else {
        return Ok(None);
    };
    let vault_path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/vault/public_key.pem");
    let vault_fingerprint = lillux::vault::read_public_key(&vault_path)?.fingerprint();
    if vault_fingerprint != document.body.vault_fingerprint {
        bail!("init completion vault fingerprint does not match the current key");
    }
    let registrations = registration_digests(app_root)?;
    if registrations != document.body.registration_digests {
        bail!("bundle registrations differ from the signed init completion record");
    }
    let generation = ryeos_node_runtime::node_policy::generation::load_policy_generation(
        app_root,
        &trust_store,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    )
    .map_err(|error| name_policy_generation_cure(app_root, error))?;
    if generation.digest() != document.body.policy_generation_digest {
        bail!("node policy generation differs from the signed init completion record");
    }
    let substrate_identity = load_substrate_identity_record(app_root)?;
    if substrate_identity.digest()? != document.body.substrate_identity_digest {
        bail!("substrate identity differs from the signed init completion record");
    }
    // The node runs under the isolation policy of the class its identity
    // binds, and no other: refuse a generation for another class here, so
    // the daemon and every stopped-node tool refuse it before using it.
    generation.require_host_class(substrate_identity.bound_host_class()?)?;
    let snapshot = ryeos_node_runtime::node_policy::load_snapshot(
        app_root,
        &trust_store,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    )?;
    if snapshot.generation_digest() != document.body.policy_generation_digest {
        bail!("capacity policy generation changed during completion verification");
    }
    let capacity_lineage = crate::native_capacity::OperatorLineage::load(app_root)?;
    document
        .body
        .capacity_account
        .require_reanchor_document(app_root, &capacity_lineage)?;

    if require_capacity_installed {
        document.body.capacity_account.require_installed(
            app_root,
            &document.body.node_fingerprint,
            snapshot.require::<ryeos_node_runtime::node_policy::sections::native_capacity::NodeNativeCapacityPolicy>()?,
        )?;
    }
    Ok(Some(InitCompletionReport {
        operator_fingerprint: document.body.operator_fingerprint,
        node_fingerprint: document.body.node_fingerprint,
        vault_fingerprint,
        policy_generation_digest: document.body.policy_generation_digest,
        substrate_identity,
        completion_digest: lillux::sha256_hex(&bytes),
        bundles_verified: registrations.len(),
        capacity_account: document.body.capacity_account,
        offline_limits: document.body.offline_limits,
        active_selection_digest: document.body.active_selection_digest,
    }))
}

/// The substrate identity the node's sealed completion vouches for: the
/// completion's integrity is proven and the recorded identity is the one it
/// seals, but whether the live policy generation, registrations or capacity
/// still match it is not asked. Replacing one policy member reads the host
/// class here when the member is a hand edit, which the
/// generation loader refuses until the replacement publishes it signed.
pub fn sealed_substrate_identity(app_root: &Path) -> Result<SubstrateIdentity> {
    let sealed =
        read_sealed_completion(app_root)?.context("node has no initialization completion")?;
    let substrate_identity = load_substrate_identity_record(app_root)?;
    if substrate_identity.digest()? != sealed.document.body.substrate_identity_digest {
        bail!("substrate identity differs from the signed init completion record");
    }
    Ok(substrate_identity)
}

/// Refuse, by name and with its cure, a completion record of a shape this
/// build no longer reads.
fn refuse_old_completion(bytes: &[u8]) -> Result<()> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).context("init completion is not JSON")?;
    let schema = value
        .pointer("/body/schema")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("none");
    if schema != INIT_COMPLETION_SCHEMA {
        return Err(anyhow::Error::new(StartupRefused::new(
            "init_completion_old_shape",
            format!(
                "init_completion_old_shape: the init completion has schema `{schema}`; this build \
                 reads `{INIT_COMPLETION_SCHEMA}`, which the node signs under the operator's \
                 request or the operator signs in the command-line tool, never from a key on \
                 the node volume. Stop the node and run `ryeos init` on this app root with its \
                 original arguments, which reseals the completion"
            ),
        )));
    }
    // The form that predates a key carrying its own authority is read by
    // nothing: say so by name before the document is parsed further.
    if value
        .pointer("/body/authority/signed_by")
        .and_then(serde_json::Value::as_str)
        == Some("operator")
    {
        return Err(anyhow::Error::new(StartupRefused::new(
            crate::apply_authority::OLD_SIGNER_FORM,
            crate::apply_authority::old_signer_form(),
        )));
    }
    Ok(())
}

/// Load substrate compatibility authority only after verifying the complete
/// operator-signed initialization fence. This is safe for stopped-node tools.
pub fn load_verified_substrate_identity(app_root: &Path) -> Result<SubstrateIdentity> {
    let completion = verify_init_completion(app_root)?
        .context("node has no verified initialization completion")?;
    Ok(completion.substrate_identity)
}

/// The substrate identity the node recorded at initialization, read from its
/// record WITHOUT verifying the init completion that vouches for it. For
/// display (`node doctor`) and for the one stopped-node command that replaces
/// the policy generation; never as authority for anything else.
pub fn load_recorded_substrate_identity(app_root: &Path) -> Result<SubstrateIdentity> {
    load_substrate_identity_record(app_root)
}

/// The substrate identity for `node reset policy-generation` when the operator
/// did not pass it. The verified identity is used whenever it can be read. It
/// cannot be read when the node's policy generation no longer loads (a build
/// that requires sections the installed generation lacks), and that is exactly
/// when the reset is needed: the completion's verification loads the policy
/// generation before it reads the identity. Only then, and only after proving
/// that the generation itself fails to load, the recorded identity is read,
/// and it is never used unseen: the refusal prints its digest, protocol,
/// profile and host class, and the operator re-runs with
/// `--substrate-image-digest` naming that digest, because the reset re-seals
/// the completion from it. Any other failure keeps its own error.
pub fn load_substrate_identity_for_policy_reset(app_root: &Path) -> Result<SubstrateIdentity> {
    let verification = match load_verified_substrate_identity(app_root) {
        Ok(identity) => return Ok(identity),
        Err(error) => error,
    };
    let trust_store = match TrustStore::load_node_registry(app_root) {
        Ok(store) => store,
        Err(_) => return Err(verification),
    };
    match ryeos_node_runtime::node_policy::generation::load_policy_generation(
        app_root,
        &trust_store,
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
    ) {
        Ok(_) => Err(verification),
        Err(generation) => {
            let recorded = load_substrate_identity_record(app_root).with_context(|| {
                format!(
                    "the substrate identity could not be verified ({verification:#}) because \
                     the policy generation does not load ({generation:#}), and the recorded \
                     identity could not be read"
                )
            })?;
            bail!(
                "the substrate identity could not be verified because the policy generation \
                 does not load ({generation:#}). The node recorded, unverified: image digest \
                 `{}`, protocol {}, profile {}, host class {}. Compare it with the digest of \
                 the release image you are installing; if they are the same image this node \
                 was initialized under, re-run with `--substrate-image-digest {}`",
                recorded.image_digest,
                recorded.protocol,
                recorded.node_profile.as_deref().unwrap_or("none"),
                recorded.host_class.as_deref().unwrap_or("none"),
                recorded.image_digest,
            )
        }
    }
}

fn prospective_bundle_records(
    plan: &ryeos_bundle::plan::BundlePlan,
    replacement: Option<(&str, &Path)>,
) -> Vec<ryeos_node_runtime::node_config_source::BundleRecord> {
    plan.bundles
        .iter()
        .map(
            |(name, bundle)| ryeos_node_runtime::node_config_source::BundleRecord {
                name: name.clone(),
                lane: None,
                path: replacement
                    .filter(|(replacement_name, _)| *replacement_name == name)
                    .map(|(_, path)| path.to_path_buf())
                    .unwrap_or_else(|| bundle.source.root_path().clone()),
                source_file: PathBuf::from(format!("prospective/{name}.yaml")),
            },
        )
        .collect()
}

fn validate_prospective_staging(
    app_root: &Path,
    bundle_name: &str,
    staging: &Path,
    plan: &ryeos_bundle::plan::BundlePlan,
    node_trust_store: &TrustStore,
    config_table: &ryeos_app::node_config::NodeConfigTable,
    policy_table: &ryeos_node_runtime::node_policy::NodePolicyTable,
    policy_snapshot: &ryeos_node_runtime::node_policy::NodePolicySnapshot,
) -> Result<()> {
    let records = prospective_bundle_records(plan, Some((bundle_name, staging)));
    let roots = records
        .iter()
        .map(|record| record.path.clone())
        .collect::<Vec<_>>();
    let loader = ryeos_app::node_config::loader::NodeConfigLoader {
        app_root,
        trust_store: node_trust_store,
    };
    let command_registration = policy_snapshot.require::<
        ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority,
    >()?;
    loader
        .load_full(config_table, &records, command_registration, policy_table)
        .with_context(|| {
            format!("completed `{bundle_name}` staging tree has invalid node config")
        })?;
    let isolation_policy = policy_snapshot.require::<ryeos_engine::isolation::IsolationPolicy>()?;
    ryeos_node_runtime::engine_init::admit_node_bundle_roots(
        app_root,
        &roots,
        node_trust_store,
        isolation_policy,
        policy_snapshot.section_digest::<ryeos_engine::isolation::IsolationPolicy>()?,
    )
    .with_context(|| {
        format!("completed `{bundle_name}` staging tree failed definition admission")
    })?;
    Ok(())
}

/// The node init profiles under a bundle source's AI directory. Named as one
/// literal path so a search for it finds every reader.
const INIT_PROFILES: &str = "node/init/profiles";

fn source_init_profiles_dir(source_dir: &Path) -> PathBuf {
    source_dir.join(ryeos_engine::AI_DIR).join(INIT_PROFILES)
}

/// The host class a node names to run its jobs with no isolation backend. It
/// is never selected implicitly; initialization must be given it by name.
const UNCONFINED_HOST_CLASS: &str = "local_unconfined";

/// The refusal for a prospective source set that fails definition admission.
/// Under an enforced lane the cause is usually the host's sandbox probe: the
/// message says so and, when the profile declares the explicit unconfined
/// class, names it as the opt-out. Initialization never falls back to it.
/// `recorded_host_class` is the host class the app root's substrate identity
/// already records, if any. A recorded class never changes, so when it differs
/// from the unconfined class the opt-out is a different, empty app root, not a
/// re-run against this one.
fn enforced_admission_refusal(
    policy: &ryeos_engine::isolation::IsolationPolicy,
    declared_host_classes: &[String],
    recorded_host_class: Option<&str>,
    cause: anyhow::Error,
) -> anyhow::Error {
    if policy.mode != ryeos_engine::isolation::IsolationMode::Enforce {
        return cause.context("prospective init source set failed definition admission");
    }
    let host_class = &policy.host_class;
    let opt_out = if host_class != UNCONFINED_HOST_CLASS
        && declared_host_classes
            .iter()
            .any(|declared| declared == UNCONFINED_HOST_CLASS)
    {
        match recorded_host_class {
            Some(recorded) if recorded != UNCONFINED_HOST_CLASS => format!(
                " This app root is already initialized with host class `{recorded}`, and a \
                 node's host class does not change, so `--host-class {UNCONFINED_HOST_CLASS}` \
                 is refused here. To run jobs unconfined as the daemon user, initialize a new, \
                 empty app root with `--host-class {UNCONFINED_HOST_CLASS}`; initialization \
                 does not select it for you."
            ),
            _ => format!(
                " To run jobs unconfined as the daemon user, re-run with `--host-class \
                 {UNCONFINED_HOST_CLASS}`; initialization does not select it for you."
            ),
        }
    } else {
        String::new()
    };
    anyhow!(
        "enforced_lane_admission_refused: host class `{host_class}` enforces execution \
         isolation, and this host's sandbox probe \
         or the prospective source set did not pass admission: {cause:#}. Fix the host (the \
         sandbox needs unprivileged user, mount and pid namespaces and the new mount API), or \
         choose a different host class.{opt_out}"
    )
}

/// Refuse, before any key or identity exists, when `profile`'s capability
/// floor requires durable app-root storage and `app_root` is not on it.
/// Whether the selected host class can have the host service it needs on a
/// host with this init system, judged from the options alone, before anything
/// is written.
pub fn preflight_host_service_adapter(
    opts: &InitOptions,
    init: lillux::host_floor::InitSystem,
) -> Result<()> {
    let Some(name) = opts.node_profile.as_deref() else {
        return Ok(());
    };
    require_source_dir(opts)?;
    let mut publisher_pins = vec![(
        decode_official_publisher_pubkey()?,
        "ryeos-official".to_owned(),
    )];
    for trust_file in &opts.trust_files {
        publisher_pins.push(
            read_trust_file(trust_file)
                .with_context(|| format!("read trust file {}", trust_file.display()))?,
        );
    }
    let existing_registry = load_existing_registry(&opts.app_root)?;
    let trust = bootstrap_trust_store(existing_registry.as_ref(), &publisher_pins)?;
    let profile = load_trusted_init_node_profile(&opts.source_dir, name, &trust)?;
    let profile = select_profile_host_class(name, &profile, opts.host_class.as_deref())?;
    require_host_service_adapter(name, &profile, init)
}

/// A host class whose jobs need process scopes runs under a host service;
/// where this host's init system has no adapter for one, refuse before
/// anything is written. A class without scopes needs no host service.
fn require_host_service_adapter(
    name: &str,
    profile: &ryeos_node_runtime::node_policy::generation::NodeInitProfile,
    init: lillux::host_floor::InitSystem,
) -> Result<()> {
    let isolation: ryeos_engine::isolation::IsolationPolicy = profile.typed_policy(
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        Path::new("selected-node-profile"),
    )?;
    let needs_service = matches!(
        isolation.process_scopes,
        ryeos_engine::isolation::IsolationProcessScopePolicy::Required { .. }
    );
    if needs_service && !init.has_host_service_adapter() {
        bail!(
            "host_service_init_unsupported: node profile `{name}`'s selected host class needs a \
             host service, and this host's init system ({}) has no adapter for one; only runit \
             and systemd have one; fix: run the node on a runit or systemd host, or inside a \
             container pass `--host-class hosted`",
            init.name()
        );
    }
    Ok(())
}

fn require_profile_storage(
    name: &str,
    profile: &ryeos_node_runtime::node_policy::generation::NodeInitProfile,
    app_root: &Path,
    observe_storage: impl FnOnce(&Path) -> lillux::process_control::RootStorageFacts,
) -> Result<()> {
    use lillux::process_control::STORAGE_DURABLE_ROOT;
    let isolation: ryeos_engine::isolation::IsolationPolicy = profile.typed_policy(
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        Path::new("selected-node-profile"),
    )?;
    let Some(entry) = isolation.requires_capabilities.iter().find(|entry| {
        entry
            .names()
            .iter()
            .any(|entry_name| entry_name == STORAGE_DURABLE_ROOT)
    }) else {
        return Ok(());
    };
    let storage = observe_storage(app_root);
    let evidence = lillux::process_control::decide_durable_root(&storage);
    let refusal = match &evidence {
        Ok(evidence) => {
            match lillux::process_control::satisfies(entry, STORAGE_DURABLE_ROOT, evidence) {
                Ok(()) => {
                    tracing::info!(profile = name, basis = %evidence.basis, "durable app-root storage proven");
                    return Ok(());
                }
                Err(mismatch) => mismatch,
            }
        }
        Err(reason) => reason.clone(),
    };
    bail!(
        "profile {name} requires {STORAGE_DURABLE_ROOT}; {refusal}. Attach a persistent volume \
         and place the app root on it. No identity or key was created."
    )
}

/// Probe, with no key or identity yet minted, the one host fact an enforced
/// lane cannot do without: an unprivileged user namespace. A host that
/// refuses it fails here, naming the cause and the cure, instead of at the
/// late admission after keys exist.
pub fn require_profile_host_check(
    name: &str,
    profile: &ryeos_node_runtime::node_policy::generation::NodeInitProfile,
) -> Result<()> {
    let isolation: ryeos_engine::isolation::IsolationPolicy = profile.typed_policy(
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        Path::new("selected-node-profile"),
    )?;
    if isolation.mode != ryeos_engine::isolation::IsolationMode::Enforce {
        return Ok(());
    }
    let Err(refusal) = host_userns_probe() else {
        return Ok(());
    };
    let cure = if refusal.apparmor_restricted {
        "This host restricts unprivileged user namespaces through AppArmor \
         (kernel.apparmor_restrict_unprivileged_userns=1). Install the AppArmor profile that \
         lets the ryeos sandbox helper create them (a per-binary profile; do not lift the \
         sysctl machine-wide), then run `ryeos init` again."
    } else {
        "Enable unprivileged user namespaces for this host (the kernel refused the request), \
         or choose a host class that does not enforce execution isolation, then run \
         `ryeos init` again."
    };
    bail!(
        "init_host_check_refused: profile {name} enforces execution isolation, and this host \
         refused an unprivileged user namespace ({} failed: errno {}). {cure} No identity or key \
         was created.",
        refusal.stage,
        refusal.errno
    )
}

#[cfg(not(test))]
fn host_userns_probe() -> Result<(), lillux::userns_probe::UsernsRefusal> {
    lillux::userns_probe::probe_unprivileged_user_namespace()
}

#[cfg(test)]
thread_local! {
    /// What the host probe reports in a test: the refusal to simulate, or
    /// nothing for a host that passes.
    pub(crate) static HOST_USERNS_PROBE: std::cell::RefCell<Option<lillux::userns_probe::UsernsRefusal>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn host_userns_probe() -> Result<(), lillux::userns_probe::UsernsRefusal> {
    HOST_USERNS_PROBE.with(|probe| match probe.borrow().clone() {
        Some(refusal) => Err(refusal),
        None => Ok(()),
    })
}

/// A node that pins a known-public key while its profile or any bundle it will
/// install is signed by an official publisher key is mixed: refuse before any
/// key or identity exists. An all-development set (a rehearsal), or one with
/// third-party bundles, is untouched. The same judgment runs at every start and
/// by doctor.
fn refuse_known_public_trust_in_mixed_set(
    opts: &InitOptions,
    publisher_pins: &[(PublicKey, String)],
) -> Result<()> {
    let held: Vec<String> = publisher_pins
        .iter()
        .map(|(key, _)| compute_fingerprint(key))
        .collect();
    // Without a known-public key there is nothing that could load beside the
    // official set, so nothing to judge.
    if !held
        .iter()
        .any(|fingerprint| ryeos_engine::trust::is_known_public(fingerprint))
    {
        return Ok(());
    }
    let unjudgeable = |reason: String| {
        anyhow::Error::new(ryeos_engine::trust::KnownPublicTrustUnjudgeable { reason })
    };
    let mut verifying = Vec::new();
    if let Some(name) = opts.node_profile.as_deref() {
        let profile = source_init_profiles_dir(&opts.source_dir).join(format!("{name}.yaml"));
        verifying.push(signer_fingerprint_of_signed_file(&profile, "#").map_err(unjudgeable)?);
    }
    for (_, bundle_path) in discover_bundles(&opts.source_dir)? {
        verifying.push(
            signer_fingerprint_of_signed_file(
                &bundle_path.join(ryeos_engine::AI_DIR).join("manifest.yaml"),
                "#",
            )
            .map_err(unjudgeable)?,
        );
    }
    ryeos_engine::trust::judge_mixed_node(
        held.iter().map(|fingerprint| {
            (
                fingerprint.as_str(),
                ryeos_engine::trust::SignerStatus::Active,
            )
        }),
        verifying.iter().map(String::as_str),
    )?;
    Ok(())
}

/// The signer named in a signed file's header, or why it cannot be read.
fn signer_fingerprint_of_signed_file(
    path: &Path,
    prefix: &str,
) -> std::result::Result<String, String> {
    let content =
        fs::read_to_string(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let envelope = SignatureEnvelope {
        prefix: prefix.into(),
        suffix: None,
        after_shebang: false,
    };
    ryeos_engine::item_resolution::parse_signature_header(&content, &envelope)
        .map(|header| header.signer_fingerprint)
        .ok_or_else(|| format!("{} has no signature header", path.display()))
}

pub fn load_trusted_init_node_profile(
    source_dir: &Path,
    name: &str,
    trust_store: &TrustStore,
) -> Result<ryeos_node_runtime::node_policy::generation::NodeInitProfile> {
    load_trusted_init_node_profile_with_digest(source_dir, name, trust_store)
        .map(|(profile, _)| profile)
}

/// A profile the shipped source tree carries, read under the node's trust and
/// narrowed to the node's host class exactly as initialization narrows it.
#[derive(Debug, Clone)]
pub struct ShippedNodeProfile {
    /// `sha256:<hex>` over the profile file's exact bytes.
    pub digest: String,
    /// The policy sections the profile would install for the host class.
    pub policies: BTreeMap<String, serde_json::Value>,
    /// The exact bundle inventory an initialization from this profile installs.
    pub bundles: Vec<String>,
    /// The sections the profile's release says a node may do without.
    pub optional_sections: Vec<String>,
}

/// Read, verify and narrow the profile `name` of `source_dir` for `app_root`,
/// as an initialization from it would.
pub fn load_shipped_node_profile(
    app_root: &Path,
    source_dir: &Path,
    name: &str,
    host_class: Option<&str>,
    trust_store: &TrustStore,
) -> Result<ShippedNodeProfile> {
    let (profile, digest) =
        load_trusted_init_node_profile_with_digest(source_dir, name, trust_store)?;
    let profile = select_profile_host_class(name, &profile, host_class)?
        .admit_import_roots(app_root)
        .context("admit declared external-content import roots")?;
    Ok(ShippedNodeProfile {
        digest,
        policies: profile.policies().clone(),
        bundles: profile.exact_bundles().to_vec(),
        optional_sections: profile.optional_sections().to_vec(),
    })
}

fn load_trusted_init_node_profile_with_digest(
    source_dir: &Path,
    name: &str,
    trust_store: &TrustStore,
) -> Result<(
    ryeos_node_runtime::node_policy::generation::NodeInitProfile,
    String,
)> {
    ryeos_node_runtime::node_policy::generation::validate_init_profile_name(name)?;
    let path = source_init_profiles_dir(source_dir).join(format!("{name}.yaml"));
    let raw = read_trusted_seed_yaml(&path, trust_store)
        .with_context(|| format!("verify init node profile {}", path.display()))?;
    let body = lillux::signature::strip_signature_lines(&raw);
    let parsed: ryeos_node_runtime::node_policy::generation::NodeInitProfile =
        serde_yaml::from_str(&body)
            .with_context(|| format!("parse init node profile {}", path.display()))?;
    parsed.validate(
        &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        &path,
    )?;
    Ok((parsed, profile_file_digest(raw.as_bytes())))
}

fn read_trusted_seed_yaml(path: &Path, trust_store: &TrustStore) -> Result<String> {
    let parent_path = path
        .parent()
        .with_context(|| format!("seed YAML has no parent: {}", path.display()))?;
    let name = path
        .file_name()
        .with_context(|| format!("seed YAML has no filename: {}", path.display()))?;
    let parent = lillux::PinnedDirectory::open(parent_path)?
        .with_context(|| format!("seed YAML parent is missing: {}", parent_path.display()))?;
    let file = parent
        .open_pinned_regular(name, false)?
        .with_context(|| format!("seed YAML is missing: {}", path.display()))?;
    let content = file.read_bounded(INIT_SEED_MAX_BYTES)?;
    let content = String::from_utf8(content)
        .with_context(|| format!("seed YAML {} is not UTF-8", path.display()))?;
    verify_trusted_seed_yaml(&content, path, trust_store)?;
    Ok(content)
}

fn verify_trusted_seed_yaml(content: &str, path: &Path, trust_store: &TrustStore) -> Result<()> {
    let envelope = SignatureEnvelope {
        prefix: "#".into(),
        suffix: None,
        after_shebang: false,
    };
    let header = ryeos_engine::item_resolution::parse_signature_header(content, &envelope)
        .with_context(|| format!("seed YAML {} has no valid signature", path.display()))?;
    let (trust_class, _) = ryeos_engine::trust::verify_item_signature(
        content,
        &header,
        &envelope,
        trust_store,
        &ryeos_engine::trust::SignerContext::bundle("init_seed"),
    )
    .with_context(|| format!("verify seed YAML signature {}", path.display()))?;
    if trust_class != TrustClass::Trusted {
        bail!(
            "seed YAML {} is not trusted (trust_class: {:?})",
            path.display(),
            trust_class
        );
    }
    Ok(())
}

/// Discover bundles in a source directory.
///
/// Scans immediate children of `source_dir` for published bundle trees
/// containing `.ryeos/manifest.yaml`. A directory containing only release source
/// material (for example `manifest.source.yaml`) is not installable and is not
/// part of the initialized generation. Hidden directories (starting with `.`)
/// and names that don't pass [`is_valid_bundle_name`] are skipped.
/// Returns `(name, source_path)` pairs sorted by name for
/// deterministic registration order.
pub fn discover_bundles(source_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    if !source_dir.is_dir() {
        bail!("source directory does not exist: {}", source_dir.display());
    }

    let mut bundles = Vec::new();
    let entries = fs::read_dir(source_dir)
        .with_context(|| format!("read source directory {}", source_dir.display()))?;

    for entry in entries {
        let entry = entry.context("read source dir entry")?;
        let file_type = entry.file_type().context("read source dir entry type")?;
        if !file_type.is_dir() {
            continue;
        }

        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // Skip hidden directories (e.g. .staging, .git)
        if name_str.starts_with('.') {
            continue;
        }

        // Skip names that don't meet bundle naming rules
        if !is_valid_bundle_name(&name_str) {
            tracing::warn!(
                name = %name_str,
                "skipping directory with invalid bundle name (must be lowercase alphanumeric, underscore, or hyphen, 1–64 chars)"
            );
            continue;
        }

        let child_path = entry.path();
        if child_path
            .join(ryeos_engine::AI_DIR)
            .join("manifest.yaml")
            .is_file()
        {
            bundles.push((name_str.into_owned(), child_path));
        }
    }

    bundles.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(bundles)
}

/// Check whether a bundle name is valid.
///
/// Rules: 1–64 chars, lowercase ASCII letters, digits, underscore, or hyphen.
/// This must match the validation in `bundle_install` and `bundle_remove`
/// service handlers so that any name discoverable by init can also be
/// managed via the service endpoints.
pub fn is_valid_bundle_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

// ── Bundle manifest (generated + signed) ───────────────────────────
pub use ryeos_bundle::manifest::{
    BundleManifest, BundleManifestSource, derive_provides_kinds, materialize_manifest,
    parse_manifest, sort_bundles_by_dependency, validate_manifest_dependencies,
};
use ryeos_bundle::plan::{BundlePlanMode, BundleSource, PlanInput, build_plan};

/// Decode the hardcoded official publisher public key into a `PublicKey`,
/// guaranteeing the fingerprint matches [`OFFICIAL_PUBLISHER_FP`].
pub(crate) fn decode_official_publisher_pubkey() -> Result<PublicKey> {
    let vk = PublicKey::from_raw(
        lillux::crypto::KeyAlgorithm::Ed25519,
        &OFFICIAL_PUBLISHER_PUBKEY,
    )
    .map_err(|e| anyhow!("hardcoded official publisher key invalid: {e}"))?;
    let fp = compute_fingerprint(&vk);
    if fp != OFFICIAL_PUBLISHER_FP {
        bail!(
            "internal error: hardcoded official publisher fingerprint {} does \
             not match SHA-256 over OFFICIAL_PUBLISHER_PUBKEY ({})",
            OFFICIAL_PUBLISHER_FP,
            fp
        );
    }
    Ok(vk)
}

/// Parse a `PUBLISHER_TRUST.toml` into its key and owner label.
fn read_trust_file(trust_file: &Path) -> Result<(PublicKey, String)> {
    let content = fs::read_to_string(trust_file)
        .with_context(|| format!("read trust file {}", trust_file.display()))?;
    let doc =
        ryeos_engine::trust::PublisherTrustDoc::parse(&content).map_err(|e| anyhow!("{e}"))?;
    let vk = doc.decode_verifying_key().map_err(|e| anyhow!("{e}"))?;
    Ok((vk, doc.owner))
}

/// The registry of an already-initialized node, or `None` for a fresh one
/// (no node identity yet). A registry that is present must load cleanly.
fn load_existing_registry(app_root: &Path) -> Result<Option<TrustStore>> {
    if !ryeos_engine::trust::node_public_identity_path(app_root).exists() {
        return Ok(None);
    }
    Ok(Some(TrustStore::load_node_registry(app_root)?))
}

/// Trust used to verify the init profile and seed data before the node key
/// can sign registry records: the existing registry (when there is one) plus
/// the publisher keys init is about to pin, all held in memory.
fn bootstrap_trust_store(
    existing: Option<&TrustStore>,
    publishers: &[(PublicKey, String)],
) -> Result<TrustStore> {
    let mut store = existing.cloned().unwrap_or_else(TrustStore::empty);
    for (key, label) in publishers {
        store = store.with_added_signer(
            key,
            label,
            ryeos_engine::trust::SignerScope::publisher_default(),
        )?;
    }
    Ok(store)
}

/// Create the Model B directory layout.
///
/// The app root contains:
/// - `node/` — mutable daemon state (identity, vault, config, bundle registrations)
/// - `state/` — CAS and runtime state
/// - `bundles/` — installed bundle content (populated by bundle installs)
fn create_layout(app_root: &Path) -> Result<()> {
    let dirs = [
        // Node tier (daemon-owned)
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("identity"),
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("auth")
            .join("authorized_keys"),
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("vault"),
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("config"),
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("bundles"),
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("engine")
            .join("kinds"),
        // CAS state
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("state")
            .join("objects"),
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("state")
            .join("locators"),
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("state")
            .join("refs"),
        // Installed bundles directory
        app_root.join(ryeos_engine::AI_DIR).join("bundles"),
        // Operator key material
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
            .operator_dir()
            .join("signing"),
    ];
    for d in &dirs {
        fs::create_dir_all(d).with_context(|| format!("create {}", d.display()))?;
    }
    let runtime_state_path = app_root.join(ryeos_engine::AI_DIR).join("state");
    let runtime_state = lillux::PinnedDirectory::open_or_create(&runtime_state_path)
        .context("pin initialized runtime-state directory")?;
    runtime_state
        .open_or_create_child(
            std::ffi::OsStr::new(ryeos_engine::roots::DAEMON_STATE_DIR),
            0o700,
        )
        .context("create initialized daemon-state authority")?;
    let recovery = runtime_state
        .open_or_create_child(std::ffi::OsStr::new("recovery"), 0o700)
        .context("create initialized recovery authority")?;
    recovery
        .open_or_create_child(std::ffi::OsStr::new("thread-projection"), 0o700)
        .context("create initialized thread-projection recovery authority")?;
    Ok(())
}

/// Load an existing key, or create one. Refuses to overwrite unless `force`.
/// Load the key at `path`, or create it. Returns whether this call created
/// it: creation is an exclusive create (it never replaces a file that appears
/// meanwhile) under the path's lock, so `true` proves this ceremony made the
/// key.
fn load_or_create_key(path: &Path) -> Result<(Ed25519SigningKey, bool)> {
    lillux::with_exclusive_file_lock(path, || load_or_create_key_locked(path))
}

fn load_or_create_key_locked(path: &Path) -> Result<(Ed25519SigningKey, bool)> {
    let existing = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("refusing unsafe signing key path {}", path.display())
        }
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).with_context(|| format!("inspect key {}", path.display())),
    };
    if existing {
        let pem = Zeroizing::new(String::from_utf8(
            lillux::read_regular_file_bounded_no_follow(path, 32 * 1024)
                .with_context(|| format!("read existing key {}", path.display()))?,
        )?);
        let key = Ed25519SigningKey::from_pkcs8_pem(pem.as_str())
            .with_context(|| format!("parse existing key {}", path.display()))?;
        return Ok((key, false));
    }
    let signing_key = lillux::crypto::create_signing_key(path)?;
    Ok((signing_key, true))
}

/// Split a supplied key that is a second first holder's from the node's
/// operator key. On a node that is set up, a key that is neither the key on
/// the node's volume nor the one its operator-genesis record names, and holds
/// a first holder's grant (the top-up's own lookup), is returned as the
/// signer of that holder's top-up and not as a supplied operator key, so the
/// rest of the run is the run of an init without a supplied key; where the
/// node's operator key is held off its volume, the run is that top-up alone.
/// A key with no such grant is refused here, before anything is written.
fn split_second_holder_key(
    app_root: &Path,
    start: StartKind,
    authority: InitAuthority<'_>,
    supplied: Option<SuppliedOperatorKey>,
    volume_key_path: &Path,
) -> Result<(Option<SuppliedOperatorKey>, Option<Ed25519SigningKey>)> {
    let Some(candidate) = supplied else {
        return Ok((None, None));
    };
    if start != StartKind::Existing || !matches!(authority, InitAuthority::OperatorProcess) {
        return Ok((Some(candidate), None));
    }
    let fingerprint = candidate.fingerprint();
    let on_volume = match fs::symlink_metadata(volume_key_path) {
        Ok(_) => Some(compute_fingerprint(
            &lillux::crypto::load_signing_key(volume_key_path)?.public_key(),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect key {}", volume_key_path.display()));
        }
    };
    let named = recorded_operator_fingerprint(app_root)?;
    if on_volume.as_deref() == Some(fingerprint.as_str())
        || named.as_deref() == Some(fingerprint.as_str())
        || (on_volume.is_none() && named.is_none())
    {
        return Ok((Some(candidate), None));
    }
    let node = ryeos_node_runtime::identity::NodeIdentity::from_signing_key(
        load_node_signing_key(app_root)?,
    )?;
    first_holder_top_up::plan(app_root, &node, &fingerprint, lillux::time::unix_secs_now())?;
    Ok((None, Some(candidate.key)))
}

/// The fingerprint the node's operator genesis records, or `None` for a root
/// that has no genesis file yet. A file that cannot be read, parsed or that
/// names no operator is `operator_genesis_unreadable`, never "no genesis".
fn recorded_operator_fingerprint(app_root: &Path) -> Result<Option<String>> {
    let path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_genesis_path();
    let Some(bytes) = lillux::read_optional_regular_file_bounded_no_follow(&path, 64 * 1024)
        .with_context(|| format!("operator_genesis_unreadable: read {}", path.display()))?
    else {
        return Ok(None);
    };
    let value: serde_json::Value = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "operator_genesis_unreadable: parse operator genesis {}",
            path.display()
        )
    })?;
    let named = value
        .get("operator_fingerprint")
        .and_then(serde_json::Value::as_str)
        .with_context(|| {
            format!(
                "operator_genesis_unreadable: the operator genesis {} names no operator",
                path.display()
            )
        })?;
    Ok(Some(named.to_owned()))
}

/// Refuses a key on the node's volume that is not the operator genesis's: a
/// run without `--operator-key` over a node whose key was supplied makes one
/// there, and it would be read as the node's own. The refusal names both
/// fingerprints and the file, and writes nothing.
fn refuse_stray_volume_operator_key(app_root: &Path, key_path: &Path) -> Result<()> {
    let Some(recorded) = recorded_operator_fingerprint(app_root)? else {
        return Ok(());
    };
    match fs::symlink_metadata(key_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect key {}", key_path.display())),
        Ok(_) => {
            let volume = lillux::crypto::load_signing_key(key_path)?;
            let volume = compute_fingerprint(&volume.public_key());
            ensure!(
                volume == recorded,
                "operator_key_stray_on_volume: the key at {} has fingerprint {volume}, but this \
                 node's operator genesis names {recorded}; an init run without --operator-key \
                 made it. After checking that its fingerprint is not the genesis's, remove that \
                 file, then run init with --operator-key and --operator-custody",
                key_path.display()
            );
            Ok(())
        }
    }
}

/// An init without `--operator-key` over a node that has an operator genesis
/// may only use the key on the node's volume: one whose key was supplied at
/// its first run has none there, and the run is refused before it writes
/// anything.
fn require_operator_key_a_keyless_init_may_use(app_root: &Path, key_path: &Path) -> Result<()> {
    if second_holder_off_volume::operator_key_off_volume(app_root, key_path)? {
        bail!(
            "operator_key_required: this node's operator key was supplied at its first run \
             and is not on its volume; run init with --operator-key <path> --operator-custody \
             <file|hardware_store>"
        );
    }
    Ok(())
}

/// A supplied operator key may stand beside no other operator key on the
/// node's volume: a different key there is refused; the same key is allowed.
fn require_no_other_volume_operator_key(path: &Path, supplied: &SuppliedOperatorKey) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect key {}", path.display())),
        Ok(_) => {
            let volume = lillux::crypto::load_signing_key(path)?;
            ensure!(
                compute_fingerprint(&volume.public_key()) == supplied.fingerprint(),
                "operator_key_conflicts_volume_key: this node already keeps a different operator \
                 key at {}; --operator-key is for a node whose operator key is not on its volume",
                path.display()
            );
            Ok(())
        }
    }
}

/// What an app root held before an initialization ceremony wrote anything.
struct PriorNodeState {
    /// `config/onboarding/init-completion.json` existed.
    completion_present: bool,
    /// Runtime or ledger state of a node identity existed: any entry of
    /// `.ryeos/state` other than the operator lock this ceremony holds, or a
    /// signer registry under `.ryeos/node/trust`.
    identity_state_present: bool,
}

impl PriorNodeState {
    fn observe(app_root: &Path) -> Result<Self> {
        let ai = app_root.join(ryeos_engine::AI_DIR);
        let completion_present = ai
            .join("config/onboarding/init-completion.json")
            .try_exists()
            .context("inspect the init completion record")?;
        let trust_present = ai
            .join(ryeos_engine::trust::NODE_TRUST_DIR)
            .try_exists()
            .context("inspect the signer registry")?;
        let state_entries = match lillux::PinnedDirectory::open(&ai.join("state"))? {
            None => false,
            Some(state) => state
                .entries_no_follow()?
                .iter()
                .any(|entry| entry.name != std::ffi::OsStr::new("operator.lock")),
        };
        Ok(Self {
            completion_present,
            identity_state_present: trust_present || state_entries,
        })
    }
}

fn load_or_create_operator_key(
    path: &Path,
    contribution: Option<Zeroizing<Vec<u8>>>,
) -> Result<(Ed25519SigningKey, bool, Option<String>)> {
    lillux::with_exclusive_file_lock(path, || {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                bail!("refusing unsafe operator key path {}", path.display())
            }
            Ok(_) => {
                let pem = Zeroizing::new(String::from_utf8(
                    lillux::read_regular_file_bounded_no_follow(path, 32 * 1024)
                        .with_context(|| format!("read existing key {}", path.display()))?,
                )?);
                let key = Ed25519SigningKey::from_pkcs8_pem(pem.as_str())
                    .with_context(|| format!("parse existing key {}", path.display()))?;
                return Ok((key, false, None));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("inspect key {}", path.display()));
            }
        }
        let mut os_random = Zeroizing::new([0_u8; 32]);
        OsRng.fill_bytes(&mut *os_random);
        let contribution_digest = contribution.as_ref().map(|contribution| {
            let mut digest = Sha256::new();
            digest.update(b"ryeos/operator-contribution/v1\0");
            digest.update(contribution.as_slice());
            digest.finalize()
        });
        let mut input = Zeroizing::new(Vec::with_capacity(64));
        input.extend_from_slice(&*os_random);
        if let Some(digest) = &contribution_digest {
            input.extend_from_slice(digest.as_slice());
        }
        let hkdf =
            hkdf::Hkdf::<Sha256>::new(Some(b"ryeos/operator-ed25519-seed/v1"), input.as_slice());
        let mut seed = Zeroizing::new([0_u8; 32]);
        hkdf.expand(b"ed25519 signing seed", &mut *seed)
            .map_err(|_| anyhow!("derive operator signing seed"))?;
        let signing_key = Ed25519SigningKey::from_seed(&seed);
        let pem = signing_key
            .to_pkcs8_pem()
            .map_err(|error| anyhow!("encode generated operator key: {error}"))?;
        lillux::atomic_write_private(path, pem.as_bytes())
            .map_err(|error| anyhow!("write generated operator key {}: {error}", path.display()))?;
        Ok((signing_key, true, contribution_digest.map(hex::encode)))
    })
}

/// Refuse before anything is written when the node key already on this root is
/// the operator key: the operator genesis must never name the node key.
fn refuse_operator_key_equal_to_existing_node_key(
    node_key_path: &Path,
    operator_fingerprint: &str,
) -> Result<()> {
    let Some(bytes) =
        lillux::read_optional_regular_file_bounded_no_follow(node_key_path, 64 * 1024)
            .with_context(|| format!("inspect node key {}", node_key_path.display()))?
    else {
        return Ok(());
    };
    let node_key = lillux::crypto::signing_key_from_pem_bytes(&bytes, node_key_path)
        .with_context(|| format!("node key at {}", node_key_path.display()))?;
    ensure!(
        compute_fingerprint(&node_key.public_key()) != operator_fingerprint,
        "operator_key_is_node_key: the operator key and the node key are the same key; they \
         must be distinct"
    );
    Ok(())
}

fn ensure_operator_genesis(
    app_root: &Path,
    signing_key: &Ed25519SigningKey,
    operator_fingerprint: &str,
    profile: Option<&InitOperatorProfile>,
    key_created: bool,
    contribution_digest: Option<&str>,
) -> Result<()> {
    let path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_genesis_path();
    lillux::with_exclusive_file_lock(&path, || {
        ensure_operator_genesis_locked(
            &path,
            signing_key,
            operator_fingerprint,
            profile,
            key_created,
            contribution_digest,
        )
    })
}

fn ensure_operator_genesis_locked(
    path: &Path,
    signing_key: &Ed25519SigningKey,
    operator_fingerprint: &str,
    profile: Option<&InitOperatorProfile>,
    key_created: bool,
    contribution_digest: Option<&str>,
) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("refusing unsafe operator genesis path {}", path.display())
        }
        Ok(_) => {
            let source = String::from_utf8(lillux::read_regular_file_bounded_no_follow(
                path,
                64 * 1024,
            )?)
            .with_context(|| format!("read operator genesis {}", path.display()))?;
            let mut value: serde_json::Value = serde_json::from_str(&source)
                .with_context(|| format!("parse operator genesis {}", path.display()))?;
            let object = value
                .as_object()
                .ok_or_else(|| anyhow!("operator genesis must be a JSON object"))?;
            let allowed = [
                "schema",
                "operator_fingerprint",
                "created_at",
                "ceremony_version",
                "display_name",
                "identity_statement",
                "contribution_digest",
                "predecessor_fingerprint",
                "predecessor_created_at",
                "signature",
            ];
            if object.keys().any(|key| !allowed.contains(&key.as_str()))
                || object.get("schema").and_then(serde_json::Value::as_str)
                    != Some("ryeos/operator-genesis/v1")
                || object
                    .get("ceremony_version")
                    .and_then(serde_json::Value::as_str)
                    != Some("1")
                || object
                    .get("created_at")
                    .and_then(serde_json::Value::as_str)
                    .is_none()
            {
                bail!("operator genesis has an invalid v1 schema");
            }
            if object
                .get("display_name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| {
                    value.chars().count() > 80 || value.chars().any(char::is_control)
                })
                || object
                    .get("identity_statement")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| {
                        value.chars().count() > 280 || value.chars().any(char::is_control)
                    })
            {
                bail!("operator genesis contains unsafe semantic identity fields");
            }
            let stored_fingerprint = value
                .get("operator_fingerprint")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("operator genesis missing operator_fingerprint"))?;
            if stored_fingerprint != operator_fingerprint {
                bail!(
                    "operator genesis fingerprint {} does not match operator key {}",
                    stored_fingerprint,
                    operator_fingerprint
                );
            }
            let signature = value
                .as_object_mut()
                .and_then(|object| object.remove("signature"))
                .and_then(|value| value.as_str().map(str::to_string))
                .ok_or_else(|| anyhow!("operator genesis missing Ed25519 signature"))?;
            let signature = lillux::crypto::TaggedSignature::parse_ed25519(&signature)
                .context("parse operator genesis signature")?;
            let canonical = lillux::canonical_json(&value)
                .map_err(|error| anyhow!("canonicalize operator genesis: {error}"))?;
            signing_key
                .public_key()
                .verify(canonical.as_bytes(), &signature)
                .context("verify operator genesis signature")?;
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect operator genesis {}", path.display()));
        }
    }

    let profile = profile.cloned().unwrap_or_default();
    let mut document = serde_json::json!({
        "schema": "ryeos/operator-genesis/v1",
        "operator_fingerprint": operator_fingerprint,
        "created_at": lillux::time::iso8601_now(),
        "ceremony_version": "1",
    });
    if let Some(display_name) = profile
        .display_name
        .filter(|value| !value.trim().is_empty())
    {
        document["display_name"] = serde_json::Value::String(display_name);
    }
    if let Some(statement) = profile
        .identity_statement
        .filter(|value| !value.trim().is_empty())
    {
        document["identity_statement"] = serde_json::Value::String(statement);
    }
    if key_created && let Some(digest) = contribution_digest {
        document["contribution_digest"] = serde_json::Value::String(digest.to_string());
    }
    let canonical = lillux::canonical_json(&document)
        .map_err(|error| anyhow!("canonicalize operator genesis: {error}"))?;
    let signature = signing_key.sign(canonical.as_bytes());
    document["signature"] = serde_json::Value::String(format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(signature.as_bytes())
    ));
    let bytes = serde_json::to_vec_pretty(&document)?;
    lillux::atomic_write(path, &bytes)
        .map_err(|error| anyhow!("write operator genesis {}: {error}", path.display()))?;
    Ok(())
}

/// The genesis a rotating operator signs with its new key, in the operator's
/// process. It is signed by the new key, carries the old display fields and
/// names the predecessor key and its creation time.
pub(crate) fn build_rotated_operator_genesis(
    app_root: &Path,
    new_key: &Ed25519SigningKey,
    predecessor_fingerprint: &str,
) -> Result<Vec<u8>> {
    let path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_genesis_path();
    let new_fingerprint = compute_fingerprint(&new_key.public_key());
    let source = String::from_utf8(lillux::read_regular_file_bounded_no_follow(
        &path,
        64 * 1024,
    )?)
    .with_context(|| format!("read operator genesis {}", path.display()))?;
    let previous: serde_json::Value = serde_json::from_str(&source)
        .with_context(|| format!("parse operator genesis {}", path.display()))?;
    let previous_fingerprint = previous
        .get("operator_fingerprint")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("operator genesis missing operator_fingerprint"))?;
    ensure!(
        previous_fingerprint == predecessor_fingerprint,
        "operator genesis names {previous_fingerprint}, not the rotating operator \
         {predecessor_fingerprint}"
    );
    let mut document = serde_json::json!({
        "schema": "ryeos/operator-genesis/v1",
        "operator_fingerprint": new_fingerprint,
        "created_at": lillux::time::iso8601_now(),
        "ceremony_version": "1",
        "predecessor_fingerprint": predecessor_fingerprint,
    });
    if let Some(created) = previous.get("created_at") {
        document["predecessor_created_at"] = created.clone();
    }
    for field in ["display_name", "identity_statement"] {
        if let Some(value) = previous.get(field) {
            document[field] = value.clone();
        }
    }
    let canonical = lillux::canonical_json(&document)
        .map_err(|error| anyhow!("canonicalize operator genesis: {error}"))?;
    let signature = new_key.sign(canonical.as_bytes());
    document["signature"] = serde_json::Value::String(format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(signature.as_bytes())
    ));
    Ok(serde_json::to_vec_pretty(&document)?)
}

/// Install the genesis a rotating operator signed with its new key. The
/// node verifies it against the new key the succession statement names: it
/// must name the new operator, name the rotating operator as predecessor, and
/// carry the new key's signature. A genesis that already names the new key is
/// left as it is.
pub(crate) fn install_rotated_operator_genesis(
    app_root: &Path,
    genesis: &[u8],
    new_key: &PublicKey,
    predecessor_fingerprint: &str,
) -> Result<()> {
    let path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_genesis_path();
    let new_fingerprint = compute_fingerprint(new_key);
    let mut document: serde_json::Value =
        serde_json::from_slice(genesis).context("parse the rotated operator genesis")?;
    ensure!(
        document.get("schema").and_then(serde_json::Value::as_str)
            == Some("ryeos/operator-genesis/v1")
            && document
                .get("operator_fingerprint")
                .and_then(serde_json::Value::as_str)
                == Some(new_fingerprint.as_str())
            && document
                .get("predecessor_fingerprint")
                .and_then(serde_json::Value::as_str)
                == Some(predecessor_fingerprint),
        "the rotated operator genesis does not name the new operator {new_fingerprint} \
         succeeding {predecessor_fingerprint}"
    );
    let signature = document
        .as_object_mut()
        .and_then(|object| object.remove("signature"))
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or_else(|| anyhow!("the rotated operator genesis carries no Ed25519 signature"))?;
    let signature = lillux::crypto::TaggedSignature::parse_ed25519(&signature)
        .context("the rotated operator genesis signature is not an Ed25519 signature")?;
    let canonical = lillux::canonical_json(&document)
        .map_err(|error| anyhow!("canonicalize operator genesis: {error}"))?;
    new_key
        .verify(canonical.as_bytes(), &signature)
        .context("the rotated operator genesis is not signed by the new operator key")?;
    lillux::with_exclusive_file_lock(&path, || {
        let source = String::from_utf8(lillux::read_regular_file_bounded_no_follow(
            &path,
            64 * 1024,
        )?)
        .with_context(|| format!("read operator genesis {}", path.display()))?;
        let previous: serde_json::Value = serde_json::from_str(&source)
            .with_context(|| format!("parse operator genesis {}", path.display()))?;
        let previous_fingerprint = previous
            .get("operator_fingerprint")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("operator genesis missing operator_fingerprint"))?;
        if previous_fingerprint == new_fingerprint {
            return Ok(());
        }
        ensure!(
            previous_fingerprint == predecessor_fingerprint,
            "operator genesis names {previous_fingerprint}, not the rotating operator \
             {predecessor_fingerprint}"
        );
        lillux::atomic_write(&path, genesis)
            .map_err(|error| anyhow!("write operator genesis {}: {error}", path.display()))
    })
}

fn validate_operator_ceremony(ceremony: &InitOperatorCeremony) -> Result<()> {
    if ceremony
        .profile
        .display_name
        .as_deref()
        .is_some_and(|value| value.chars().count() > 80 || value.chars().any(char::is_control))
    {
        bail!("operator display name exceeds 80 characters or contains control characters");
    }
    if ceremony
        .profile
        .identity_statement
        .as_deref()
        .is_some_and(|value| value.chars().count() > 280 || value.chars().any(char::is_control))
    {
        bail!("operator identity statement exceeds 280 characters or contains control characters");
    }
    if let Some(name) = &ceremony.node_name {
        ryeos_node_runtime::node_name::validate_node_name(name)
            .context("node_name_invalid: --node-name")?;
    }
    if ceremony
        .entropy_contribution
        .as_ref()
        .is_some_and(|value| value.len() > 4096)
    {
        bail!("operator entropy contribution exceeds 4096 bytes");
    }
    Ok(())
}

/// Sanity check helper exposed for tests.
#[doc(hidden)]
pub fn _decode_official_publisher_pubkey_for_tests() -> Result<PublicKey> {
    decode_official_publisher_pubkey()
}

/// Compile-time-ish self-check: encode the platform pubkey for inclusion
/// in error messages or audit logs.
pub fn official_publisher_pubkey_b64() -> String {
    base64::engine::general_purpose::STANDARD.encode(OFFICIAL_PUBLISHER_PUBKEY)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_file(dir: &Path, name: &str) -> (PathBuf, Ed25519SigningKey) {
        let path = dir.join(name);
        let key = lillux::crypto::create_signing_key(&path).expect("create key");
        (path, key)
    }

    #[test]
    fn a_supplied_operator_key_is_read_only_from_an_owner_only_file_outside_the_app_root() {
        let app_root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let (path, key) = key_file(outside.path(), "operator.pem");
        let supplied = SuppliedOperatorKey::read(&path, app_root.path()).unwrap();
        assert_eq!(
            supplied.fingerprint(),
            compute_fingerprint(&key.public_key())
        );
        assert!(
            !format!("{supplied:?}").contains("BEGIN"),
            "Debug never prints the key"
        );

        let relative =
            SuppliedOperatorKey::read(Path::new("operator.pem"), app_root.path()).unwrap_err();
        assert!(format!("{relative:#}").contains("operator_key_path_invalid"));

        let (inside, _) = key_file(app_root.path(), "operator.pem");
        let inside = SuppliedOperatorKey::read(&inside, app_root.path()).unwrap_err();
        assert!(
            format!("{inside:#}").contains("operator_key_inside_app_root"),
            "{inside:#}"
        );

        lillux::set_open_regular_file_mode(&fs::File::open(&path).unwrap(), 0o640).unwrap();
        let readable = SuppliedOperatorKey::read(&path, app_root.path()).unwrap_err();
        assert!(
            format!("{readable:#}").contains("mode 0600"),
            "{readable:#}"
        );
    }

    #[test]
    fn an_operator_key_equal_to_the_existing_node_key_is_refused_before_any_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let node_key = dir.path().join("identity/private_key.pem");
        fs::create_dir_all(node_key.parent().unwrap()).unwrap();
        let key = lillux::crypto::create_signing_key(&node_key).unwrap();
        let node_fp = compute_fingerprint(&key.public_key());
        let refused =
            refuse_operator_key_equal_to_existing_node_key(&node_key, &node_fp).unwrap_err();
        assert!(
            format!("{refused:#}").contains("operator_key_is_node_key"),
            "{refused:#}"
        );
        refuse_operator_key_equal_to_existing_node_key(&node_key, &"a".repeat(64)).unwrap();
        refuse_operator_key_equal_to_existing_node_key(
            &dir.path().join("absent/private_key.pem"),
            &node_fp,
        )
        .unwrap();
    }

    #[test]
    fn a_supplied_key_stands_beside_no_other_volume_operator_key() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("volume/private_key.pem");
        let outside = tempfile::tempdir().unwrap();
        let (path, _) = key_file(outside.path(), "operator.pem");
        let supplied = SuppliedOperatorKey::read(&path, dir.path().join("root").as_path()).unwrap();
        require_no_other_volume_operator_key(&volume, &supplied).unwrap();

        fs::create_dir_all(volume.parent().unwrap()).unwrap();
        fs::copy(&path, &volume).unwrap();
        require_no_other_volume_operator_key(&volume, &supplied).unwrap();

        fs::remove_file(&volume).unwrap();
        lillux::crypto::create_signing_key(&volume).unwrap();
        let conflict = require_no_other_volume_operator_key(&volume, &supplied).unwrap_err();
        assert!(
            format!("{conflict:#}").contains("operator_key_conflicts_volume_key"),
            "{conflict:#}"
        );
    }

    #[test]
    fn the_prior_node_state_is_seen_before_a_ceremony_writes_anything() {
        let root = tempfile::tempdir().unwrap();
        let ai = root.path().join(ryeos_engine::AI_DIR);
        let fresh = PriorNodeState::observe(root.path()).unwrap();
        assert!(!fresh.completion_present && !fresh.identity_state_present);

        // The operator lock the ceremony itself holds is not prior state.
        fs::create_dir_all(ai.join("state")).unwrap();
        fs::write(ai.join("state/operator.lock"), b"").unwrap();
        assert!(
            !PriorNodeState::observe(root.path())
                .unwrap()
                .identity_state_present
        );

        fs::create_dir_all(ai.join("state/offline-operations/ledger")).unwrap();
        assert!(
            PriorNodeState::observe(root.path())
                .unwrap()
                .identity_state_present
        );
        fs::remove_dir_all(ai.join("state/offline-operations")).unwrap();

        fs::create_dir_all(ai.join(ryeos_engine::trust::NODE_TRUST_DIR)).unwrap();
        assert!(
            PriorNodeState::observe(root.path())
                .unwrap()
                .identity_state_present
        );

        fs::create_dir_all(ai.join("config/onboarding")).unwrap();
        fs::write(ai.join("config/onboarding/init-completion.json"), b"{}").unwrap();
        assert!(
            PriorNodeState::observe(root.path())
                .unwrap()
                .completion_present
        );
    }

    #[test]
    fn a_node_key_reports_creation_only_when_this_call_made_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity/private_key.pem");
        let (created, first) = load_or_create_key(&path).unwrap();
        assert!(first);
        let (loaded, again) = load_or_create_key(&path).unwrap();
        assert!(!again);
        assert_eq!(created.public_key(), loaded.public_key());
    }

    #[test]
    fn operator_creation_keeps_os_randomness_and_never_replaces_an_existing_key() {
        let tmp = tempfile::tempdir().expect("temporary directory");
        let first_path = tmp.path().join("first/private_key.pem");
        let second_path = tmp.path().join("second/private_key.pem");
        fs::create_dir_all(first_path.parent().expect("first parent")).expect("first key dir");
        fs::create_dir_all(second_path.parent().expect("second parent")).expect("second key dir");
        let contribution = || Zeroizing::new(b"same human contribution".to_vec());

        let (first, first_created, first_digest) =
            load_or_create_operator_key(&first_path, Some(contribution())).expect("first key");
        let (second, second_created, second_digest) =
            load_or_create_operator_key(&second_path, Some(contribution())).expect("second key");
        assert!(first_created && second_created);
        assert_eq!(first_digest, second_digest);
        assert_ne!(
            first.public_key().raw_bytes(),
            second.public_key().raw_bytes(),
            "equal human input must not reproduce an operator key"
        );

        let original = fs::read(&first_path).expect("read original key");
        let (reloaded, created, digest) = load_or_create_operator_key(
            &first_path,
            Some(Zeroizing::new(b"different contribution".to_vec())),
        )
        .expect("reload key");
        assert!(!created);
        assert!(digest.is_none());
        assert_eq!(first.public_key(), reloaded.public_key());
        assert_eq!(original, fs::read(&first_path).expect("read preserved key"));
    }

    #[test]
    fn official_publisher_fingerprint_matches_hardcoded_pubkey() {
        let vk = decode_official_publisher_pubkey().expect("decode pubkey");
        assert_eq!(compute_fingerprint(&vk), OFFICIAL_PUBLISHER_FP);
    }

    /// A source tree with one bundle whose manifest header names `signer`.
    fn source_with_bundle_signed_by(signer: &Ed25519SigningKey) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("core/.ryeos");
        fs::create_dir_all(&bundle).unwrap();
        fs::write(
            bundle.join("manifest.yaml"),
            lillux::signature::sign_content("name: core\n", signer, "#", None),
        )
        .unwrap();
        dir
    }

    fn development_signing_key() -> Ed25519SigningKey {
        lillux::crypto::load_signing_key(&workspace_root().join(".dev-keys/PUBLISHER_DEV.pem"))
            .unwrap()
    }

    fn pins_with_the_development_key() -> Vec<(PublicKey, String)> {
        vec![
            (
                Ed25519SigningKey::generate().public_key(),
                "official".to_owned(),
            ),
            read_trust_file(&dev_trust_file()).unwrap(),
        ]
    }

    #[test]
    fn the_pinned_official_fingerprint_is_on_the_shared_official_list() {
        assert!(
            ryeos_engine::trust::OFFICIAL_PUBLISHER_FINGERPRINTS.contains(&OFFICIAL_PUBLISHER_FP)
        );
        assert_eq!(
            compute_fingerprint(&decode_official_publisher_pubkey().unwrap()),
            OFFICIAL_PUBLISHER_FP
        );
    }

    #[test]
    fn init_refuses_the_development_trust_file_beside_an_official_signed_bundle() {
        let official = Ed25519SigningKey::generate();
        let _official =
            ryeos_engine::trust::treat_as_official(&compute_fingerprint(&official.public_key()));
        let source = source_with_bundle_signed_by(&official);
        let state = tempfile::tempdir().unwrap();
        let mut opts = make_opts(state.path(), state.path());
        opts.source_dir = source.path().to_path_buf();
        opts.node_profile = None;
        let error = refuse_known_public_trust_in_mixed_set(&opts, &pins_with_the_development_key())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("known_public_trust_in_mixed_node"),
            "{error:#}"
        );
    }

    #[test]
    fn init_refuses_the_development_trust_file_beside_an_unsigned_bundle_manifest() {
        let source = tempfile::tempdir().unwrap();
        let bundle = source.path().join("core/.ryeos");
        fs::create_dir_all(&bundle).unwrap();
        fs::write(bundle.join("manifest.yaml"), "name: core\n").unwrap();
        let state = tempfile::tempdir().unwrap();
        let mut opts = make_opts(state.path(), state.path());
        opts.source_dir = source.path().to_path_buf();
        opts.node_profile = None;
        let error = refuse_known_public_trust_in_mixed_set(&opts, &pins_with_the_development_key())
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("known_public_trust_unjudgeable"),
            "{error:#}"
        );
    }

    #[test]
    fn init_accepts_the_development_trust_file_beside_a_third_party_signed_bundle() {
        let third_party = Ed25519SigningKey::generate();
        let source = source_with_bundle_signed_by(&third_party);
        let state = tempfile::tempdir().unwrap();
        let mut opts = make_opts(state.path(), state.path());
        opts.source_dir = source.path().to_path_buf();
        opts.node_profile = None;
        refuse_known_public_trust_in_mixed_set(&opts, &pins_with_the_development_key()).unwrap();
    }

    #[test]
    fn init_accepts_the_development_trust_file_on_an_all_development_set() {
        let source = source_with_bundle_signed_by(&development_signing_key());
        let state = tempfile::tempdir().unwrap();
        let mut opts = make_opts(state.path(), state.path());
        opts.source_dir = source.path().to_path_buf();
        opts.node_profile = None;
        refuse_known_public_trust_in_mixed_set(&opts, &pins_with_the_development_key()).unwrap();
    }

    #[test]
    fn init_accepts_an_official_signed_set_with_no_development_trust_file() {
        let official = Ed25519SigningKey::generate();
        let source = source_with_bundle_signed_by(&official);
        let state = tempfile::tempdir().unwrap();
        let mut opts = make_opts(state.path(), state.path());
        opts.source_dir = source.path().to_path_buf();
        opts.node_profile = None;
        opts.trust_files = Vec::new();
        let pins = vec![(official.public_key(), "official".to_owned())];
        refuse_known_public_trust_in_mixed_set(&opts, &pins).unwrap();
    }

    fn dev_trust_file() -> PathBuf {
        workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml")
    }

    fn make_opts(state: &Path, _user: &Path) -> InitOptions {
        InitOptions {
            app_root: state.to_path_buf(),
            bind: None,
            uds_path: None,
            source_dir: workspace_root().join("bundles"),
            trust_files: vec![dev_trust_file()],
            node_profile: Some("standard".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: Some(
                SubstrateIdentity::new(
                    format!("sha256:{}", "1".repeat(64)),
                    1,
                    Some("standard".to_owned()),
                    Some("local".to_owned()),
                )
                .unwrap(),
            ),
            replace_node_policy_generation: false,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        }
    }

    fn copy_source_seed(target_source: &Path) {
        copy_dir_recursive(
            &workspace_root().join("bundles/.ryeos"),
            &target_source.join(".ryeos"),
        )
        .expect("copy source-root seed data");
    }

    #[test]
    fn bundle_inventory_accepts_only_canonical_regular_transaction_locks() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_root = tmp.path().join(ryeos_engine::AI_DIR).join("bundles");
        fs::create_dir_all(&bundle_root).unwrap();

        fs::write(bundle_root.join(".core.lock"), b"").unwrap();
        assert!(installed_bundle_names(tmp.path()).unwrap().is_empty());

        fs::write(bundle_root.join("unexpected"), b"").unwrap();
        assert!(installed_bundle_names(tmp.path()).is_err());
        fs::remove_file(bundle_root.join("unexpected")).unwrap();

        fs::remove_file(bundle_root.join(".core.lock")).unwrap();
        std::os::unix::fs::symlink("missing", bundle_root.join(".core.lock")).unwrap();
        assert!(installed_bundle_names(tmp.path()).is_err());
    }

    #[test]
    fn run_installs_discovered_bundles() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let report = run_init(&make_opts(&state, &user)).expect("init");
        assert_eq!(report.official_publisher_pinned, OFFICIAL_PUBLISHER_FP);

        // Both bundles discovered and installed
        assert!(
            report.bundles_installed.contains(&"core".to_string()),
            "core must be in installed list: {:?}",
            report.bundles_installed
        );
        for name in ["knowledge", "directive", "graph", "ryeos-docs"] {
            assert!(
                report.bundles_installed.contains(&name.to_string()),
                "{name} must be in installed list: {:?}",
                report.bundles_installed
            );
        }

        // Core at .ryeos/bundles/core/.ryeos/
        assert!(
            state.join(".ryeos/bundles/core/.ryeos").is_dir(),
            "core should be installed at .ryeos/bundles/core/.ryeos/"
        );
        for name in ["knowledge", "directive", "graph", "ryeos-docs"] {
            assert!(
                state
                    .join(".ryeos/bundles")
                    .join(name)
                    .join(".ryeos")
                    .is_dir(),
                "{name} should be installed at .ryeos/bundles/{name}/.ryeos/"
            );
        }
        // Registrations
        assert!(state.join(".ryeos/node/bundles/core.yaml").exists());
        for name in ["knowledge", "directive", "graph", "ryeos-docs"] {
            assert!(
                state
                    .join(".ryeos/node/bundles")
                    .join(format!("{name}.yaml"))
                    .exists(),
                "{name} registration must exist"
            );
        }
        let core_registration = fs::read_to_string(state.join(".ryeos/node/bundles/core.yaml"))
            .expect("read core registration");
        let registration_body: serde_json::Value = serde_yaml::from_str(
            &lillux::signature::strip_signature_lines_with_envelope(&core_registration, "#", None),
        )
        .expect("parse signed core registration body");
        assert_eq!(
            registration_body,
            bundle_registration_value(&state.join(".ryeos/bundles/core")),
            "bundle registration must name only its node-owned installed path; command authority comes from node policy"
        );
        // Kind schemas inside core
        assert!(
            state
                .join(".ryeos/bundles/core/.ryeos/node/engine/kinds")
                .is_dir(),
            "core kind schemas must be inside the installed bundle"
        );
        assert!(state.join(".ryeos/node/identity/private_key.pem").exists());
        assert!(state.join(".ryeos/node/vault").is_dir());
        assert!(
            state
                .join(".ryeos/node/operator/signing/private_key.pem")
                .exists()
        );
    }

    fn ephemeral_root(app_root: &Path) -> lillux::process_control::RootStorageFacts {
        lillux::process_control::RootStorageFacts {
            path: app_root.display().to_string(),
            filesystem: Some("overlay".to_owned()),
            f_type: Some(0x794c_7630),
            mount_id: Some(1),
            mount_point: Some("/".to_owned()),
            mount_source: Some("overlay".to_owned()),
            root_mount_id: Some(1),
            private_pid_namespace: Some(true),
            hypervisor: None,
            hypervisor_basis: "fixture".to_owned(),
            kernel_kind: "native".to_owned(),
        }
    }

    #[test]
    fn a_profile_requiring_durable_storage_refuses_an_ephemeral_root_before_any_key() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let error =
            run_init_on_storage(&make_opts(&state, tmp.path()), None, ephemeral_root, |_| {
                Ok(())
            })
            .expect_err("an ephemeral root must refuse a durable-storage profile");
        let text = format!("{error:#}");
        assert!(
            text.contains("profile standard requires storage:durable_root"),
            "{text}"
        );
        assert!(
            text.contains("is on overlay (the container's writable layer)"),
            "{text}"
        );
        assert!(text.contains("Attach a persistent volume"), "{text}");
        assert!(text.contains("No identity or key was created"), "{text}");
        assert!(
            !state
                .join(".ryeos/node/operator/signing/private_key.pem")
                .exists()
        );
        assert!(!state.join(".ryeos/node/identity/private_key.pem").exists());
        assert!(
            !state
                .join(".ryeos/node/identity/public-identity.json")
                .exists()
        );
        assert!(!state.join(".ryeos/node/vault/private_key.pem").exists());
        assert!(!state.join(".ryeos/node/vault/public_key.pem").exists());
    }

    #[test]
    fn the_member_profile_refuses_an_ephemeral_root_before_any_key() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = make_opts(&state, tmp.path());
        opts.node_profile = Some("member".to_owned());
        opts.host_class = Some("hosted".to_owned());
        opts.substrate_identity = Some(
            SubstrateIdentity::new(
                format!("sha256:{}", "1".repeat(64)),
                1,
                Some("member".to_owned()),
                Some("hosted".to_owned()),
            )
            .unwrap(),
        );
        let error = run_init_on_storage(&opts, None, ephemeral_root, |_| Ok(()))
            .expect_err("an ephemeral root must refuse the member profile");
        let text = format!("{error:#}");
        assert!(
            text.contains("profile member requires storage:durable_root"),
            "{text}"
        );
        assert!(text.contains("No identity or key was created"), "{text}");
        assert!(!state.join(".ryeos/node/identity/private_key.pem").exists());
        assert!(
            !state
                .join(".ryeos/node/operator/signing/private_key.pem")
                .exists()
        );
    }

    fn durable_root(app_root: &Path) -> lillux::process_control::RootStorageFacts {
        lillux::process_control::RootStorageFacts {
            path: app_root.display().to_string(),
            filesystem: Some("ext4".to_owned()),
            f_type: Some(0xEF53),
            mount_id: Some(40),
            mount_point: Some("/data".to_owned()),
            mount_source: Some("/dev/vdb".to_owned()),
            root_mount_id: Some(20),
            private_pid_namespace: Some(true),
            hypervisor: None,
            hypervisor_basis: "fixture".to_owned(),
            kernel_kind: "native".to_owned(),
        }
    }

    #[test]
    fn the_member_profile_initialises_on_a_durable_root() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = make_opts(&state, tmp.path());
        opts.node_profile = Some("member".to_owned());
        opts.host_class = Some("hosted".to_owned());
        opts.substrate_identity = Some(
            SubstrateIdentity::new(
                format!("sha256:{}", "1".repeat(64)),
                1,
                Some("member".to_owned()),
                Some("hosted".to_owned()),
            )
            .unwrap(),
        );
        run_init_on_storage(&opts, None, durable_root, |_| Ok(()))
            .expect("a durable root must admit the member profile");
        assert!(state.join(".ryeos/node/identity/private_key.pem").exists());
    }

    /// What taking the state lock itself creates before any run writes.
    fn lock_scaffold(path: &Path) -> bool {
        [".ryeos", ".ryeos/state", ".ryeos/state/operator.lock"]
            .iter()
            .any(|scaffold| path == Path::new(scaffold))
    }

    fn tree_of(root: &Path) -> std::collections::BTreeSet<PathBuf> {
        rollback::tree_paths(root)
    }

    fn member_opts(state: &Path, tmp: &Path) -> InitOptions {
        let mut opts = make_opts(state, tmp);
        opts.node_profile = Some("member".to_owned());
        opts.host_class = Some("hosted".to_owned());
        opts.substrate_identity = Some(
            SubstrateIdentity::new(
                format!("sha256:{}", "1".repeat(64)),
                1,
                Some("member".to_owned()),
                Some("hosted".to_owned()),
            )
            .unwrap(),
        );
        opts
    }

    fn refuse_userns() {
        HOST_USERNS_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(lillux::userns_probe::UsernsRefusal {
                stage: "unshare",
                errno: 13,
                apparmor_restricted: true,
            });
        });
    }

    fn allow_userns() {
        HOST_USERNS_PROBE.with(|probe| *probe.borrow_mut() = None);
    }

    #[test]
    fn a_refused_host_check_names_cause_and_cure_and_leaves_the_root_as_found() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        fs::create_dir_all(&state).unwrap();
        let before = tree_of(&state);
        refuse_userns();
        let error = run_init_on_storage(&make_opts(&state, tmp.path()), None, durable_root, |_| {
            Ok(())
        })
        .expect_err("a host that refuses user namespaces must refuse init");
        allow_userns();
        let text = format!("{error:#}");
        assert!(text.starts_with("init_host_check_refused:"), "{text}");
        assert!(text.contains("AppArmor"), "{text}");
        assert!(
            text.contains("do not lift the sysctl machine-wide"),
            "{text}"
        );
        assert!(text.contains("No identity or key was created"), "{text}");
        let after: Vec<_> = tree_of(&state)
            .into_iter()
            .filter(|path| !lock_scaffold(path))
            .collect();
        let before: Vec<_> = before
            .into_iter()
            .filter(|path| !lock_scaffold(path))
            .collect();
        assert_eq!(after, before, "the refused run left paths behind");
    }

    #[test]
    fn a_late_failure_of_a_first_init_leaves_no_created_file_and_a_retry_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = member_opts(&state, tmp.path());
        let error = run_init_on_storage(&opts, None, durable_root, |progress| {
            if progress.phase == InitPhase::Finalizing {
                bail!("simulated late failure");
            }
            Ok(())
        })
        .expect_err("the injected failure must surface");
        assert!(
            format!("{error:#}").contains("simulated late failure"),
            "the run failed somewhere other than the injected point: {error:#}"
        );
        let leftover: Vec<_> = tree_of(&state)
            .into_iter()
            .filter(|path| !lock_scaffold(path))
            .collect();
        assert!(leftover.is_empty(), "left behind: {leftover:?}");
        assert!(
            !tree_of(&state)
                .iter()
                .any(|path| path.extension().is_some_and(|ext| ext == "pem")),
            "a key file survived the rollback"
        );
        run_init_on_storage(&opts, None, durable_root, |_| Ok(()))
            .expect("a retry after the failure must succeed");
        assert!(
            state
                .join(".ryeos/node/operator/signing/private_key.pem")
                .exists()
        );
    }

    fn key_fingerprints(state: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        tree_of(state)
            .into_iter()
            .filter(|path| path.extension().is_some_and(|ext| ext == "pem"))
            .map(|path| {
                let bytes = fs::read(state.join(&path)).unwrap();
                (path, bytes)
            })
            .collect()
    }

    #[test]
    fn a_root_left_by_a_failed_first_init_resumes_with_the_same_keys_and_a_ledger_blocks_it() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = member_opts(&state, tmp.path());
        // The real failure: the first run stops late with its journal off, as
        // a run from before the journal did, leaving the identity, keys and
        // registry on disk.
        {
            let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
                &ryeos_node_runtime::state_lock::default_lock_path(&state),
            )
            .unwrap();
            run_init_under_lock_on_storage(
                &opts,
                InitAuthority::OperatorProcess,
                None,
                &lock,
                None,
                durable_root,
                |progress| {
                    if progress.phase == InitPhase::DiscoveringBundles {
                        bail!("simulated failure before the bundles install");
                    }
                    Ok(())
                },
            )
            .expect_err("the first run fails before its bundles install");
        }
        let keys = key_fingerprints(&state);
        assert!(!keys.is_empty(), "the failed first run left no keys");
        // Plain init resumes: it is not refused as incomplete, and its keys
        // are the ones already on disk, whether it finishes or fails again.
        let mut finalized = false;
        run_init_on_storage(&opts, None, durable_root, |progress| {
            finalized |= progress.phase == InitPhase::Finalizing;
            Ok(())
        })
        .expect("a plain re-run resumes the root the failed first run left");
        assert!(finalized, "the resume never reached Finalizing");
        // Every key the failed run made is still there, byte for byte; the
        // resume may add the keys the failed run never reached.
        let after = key_fingerprints(&state);
        for kept in &keys {
            assert!(
                after.contains(kept),
                "a resume replaced {}",
                kept.0.display()
            );
        }
        // The same root with an accounting anchor is not resumed.
        let anchor = state
            .join(".ryeos/state")
            .join(ryeos_app::accounting_anchor::ACCOUNTING_ANCHOR_FILENAME);
        if !anchor.exists() {
            fs::write(&anchor, b"anchor").unwrap();
        }
        let completion = init_completion_path(&state);
        if completion.exists() {
            fs::remove_file(&completion).unwrap();
        }
        let error = run_init_on_storage(&opts, None, durable_root, |_| Ok(()))
            .expect_err("a root holding an accounting anchor is not resumed");
        let text = format!("{error:#}");
        assert!(text.starts_with("init_incomplete_root:"), "{text}");
        assert!(text.contains("the accounting anchor"), "{text}");
    }

    #[test]
    fn a_resumed_init_that_fails_again_leaves_no_new_key_or_file() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = member_opts(&state, tmp.path());
        // A real first run, journal off, leaves its real operator and node
        // keys behind; the resume then fails late again.
        {
            let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
                &ryeos_node_runtime::state_lock::default_lock_path(&state),
            )
            .unwrap();
            run_init_under_lock_on_storage(
                &opts,
                InitAuthority::OperatorProcess,
                None,
                &lock,
                None,
                durable_root,
                |progress| {
                    if progress.phase == InitPhase::DiscoveringBundles {
                        bail!("simulated failure before the bundles install");
                    }
                    Ok(())
                },
            )
            .expect_err("the first run fails before its bundles install");
        }
        let operator_key =
            ryeos_engine::roots::RuntimeRoot::new(state.clone()).operator_signing_key_path();
        lillux::crypto::load_signing_key(&operator_key).expect("the operator key is a real key");
        let before = tree_of(&state);
        let keys = key_fingerprints(&state);
        let mut finalized = false;
        let error = run_init_on_storage(&opts, None, durable_root, |progress| {
            if progress.phase == InitPhase::Finalizing {
                finalized = true;
                bail!("simulated late failure");
            }
            Ok(())
        })
        .expect_err("the resume fails again");
        assert!(finalized, "the resume stopped before Finalizing: {error:#}");
        let after = tree_of(&state);
        let new_pems: Vec<_> = after
            .difference(&before)
            .filter(|path| path.extension().is_some_and(|ext| ext == "pem"))
            .collect();
        assert!(new_pems.is_empty(), "new key files: {new_pems:?}");
        assert_eq!(key_fingerprints(&state), keys);
        let created: Vec<_> = after
            .difference(&before)
            .filter(|path| !lock_scaffold(path))
            .collect();
        assert!(created.is_empty(), "left behind: {created:?}");
    }

    #[test]
    fn a_run_on_an_existing_node_never_runs_the_host_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, tmp.path());
        let key_path =
            ryeos_engine::roots::RuntimeRoot::new(state.clone()).operator_signing_key_path();
        fs::create_dir_all(key_path.parent().unwrap()).unwrap();
        fs::write(&key_path, b"key").unwrap();
        // A node whose own init transaction is open is an existing node.
        let marker = init_transaction_marker_path(&state);
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, b"open\n").unwrap();
        refuse_userns();
        let error = run_init_on_storage(&opts, None, durable_root, |_| Ok(()))
            .expect_err("the fixture is not a whole node");
        allow_userns();
        assert!(
            !format!("{error:#}").starts_with("init_host_check_refused"),
            "an existing node was probed: {error:#}"
        );
    }

    #[test]
    fn a_planted_capacity_issuance_or_ledger_blocks_a_resume_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = member_opts(&state, tmp.path());
        let key_path =
            ryeos_engine::roots::RuntimeRoot::new(state.clone()).operator_signing_key_path();
        fs::create_dir_all(key_path.parent().unwrap()).unwrap();
        fs::write(&key_path, b"key").unwrap();
        for (relative, named) in [
            (
                ".ryeos/config/onboarding/native-capacity-issuance.json",
                "the capacity issuance",
            ),
            (".ryeos/node/native-capacity/account", "the capacity ledger"),
            (
                &format!(
                    ".ryeos/state/{}",
                    ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME
                ),
                "the accounting ledger",
            ),
        ] {
            let path = state.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"x").unwrap();
            let error = run_init_on_storage(&opts, None, durable_root, |_| Ok(()))
                .expect_err("a root holding it is not resumed");
            let text = format!("{error:#}");
            assert!(text.starts_with("init_incomplete_root:"), "{text}");
            assert!(text.contains(named), "{text}");
            fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn a_failed_run_on_a_root_with_an_operator_key_never_rolls_it_back() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = member_opts(&state, tmp.path());
        let key_path =
            ryeos_engine::roots::RuntimeRoot::new(state.clone()).operator_signing_key_path();
        fs::create_dir_all(key_path.parent().unwrap()).unwrap();
        fs::write(&key_path, b"not a key").unwrap();
        let marker = state.join(".ryeos/node/identity/kept.txt");
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, b"kept").unwrap();
        run_init_on_storage(&opts, None, durable_root, |progress| {
            if progress.phase == InitPhase::Finalizing {
                bail!("simulated late failure");
            }
            Ok(())
        })
        .expect_err("a root with an unreadable operator key cannot initialise");
        assert!(key_path.exists(), "an existing operator key was removed");
        assert!(marker.exists(), "an existing node file was removed");
    }

    fn authored_profile(
        name: &str,
    ) -> ryeos_node_runtime::node_policy::generation::NodeInitProfile {
        let raw = fs::read_to_string(
            workspace_root().join(format!("bundles/.ryeos/node/init/profiles/{name}.yaml")),
        )
        .unwrap();
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw)).unwrap()
    }

    #[test]
    fn an_enforced_lane_that_fails_admission_names_the_explicit_unconfined_opt_out() {
        let mut policy = ryeos_engine::isolation::IsolationPolicy::disabled_for_authoring();
        policy.host_class = "local".to_owned();
        policy.mode = ryeos_engine::isolation::IsolationMode::Enforce;
        let declared = ["local".to_owned(), "local_unconfined".to_owned()];
        let text = format!(
            "{:#}",
            enforced_admission_refusal(&policy, &declared, None, anyhow!("no user namespace"))
        );
        assert!(
            text.starts_with("enforced_lane_admission_refused:"),
            "{text}"
        );
        assert!(text.contains("no user namespace"), "{text}");
        assert!(text.contains("--host-class local_unconfined"), "{text}");
        // An app root already initialized with another class cannot take the
        // unconfined class; the refusal names a new app root instead.
        let text = format!(
            "{:#}",
            enforced_admission_refusal(
                &policy,
                &declared,
                Some("local"),
                anyhow!("no user namespace")
            )
        );
        assert!(
            text.starts_with("enforced_lane_admission_refused:"),
            "{text}"
        );
        assert!(
            text.contains("already initialized with host class `local`"),
            "{text}"
        );
        assert!(text.contains("new, empty app root"), "{text}");
        assert!(!text.contains("re-run with"), "{text}");
        // A profile that declares no unconfined class offers none.
        let text = format!(
            "{:#}",
            enforced_admission_refusal(
                &policy,
                &["local".to_owned()],
                Some("local"),
                anyhow!("probe failed")
            )
        );
        assert!(!text.contains("local_unconfined"), "{text}");
        // A disabled lane keeps the plain admission failure.
        policy.mode = ryeos_engine::isolation::IsolationMode::Disabled;
        let text = format!(
            "{:#}",
            enforced_admission_refusal(&policy, &declared, None, anyhow!("bad bundle"))
        );
        assert!(!text.contains("local_unconfined"), "{text}");
        assert!(text.contains("bad bundle"), "{text}");
    }

    #[test]
    fn a_failed_first_init_retires_its_identity_and_never_an_existing_one() {
        let dir = tempfile::tempdir().unwrap();
        let identity = SubstrateIdentity::new(
            format!("sha256:{}", "a".repeat(64)),
            1,
            Some("core".to_owned()),
            Some("local".to_owned()),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join(ryeos_engine::AI_DIR)).unwrap();
        publish_substrate_identity(dir.path(), &identity, false).unwrap();
        let path = substrate_identity_path(dir.path());
        assert!(path.exists());
        // A record that predates the invocation stays.
        retire_first_init_identity(dir.path(), false).unwrap();
        assert!(path.exists());
        // The record this invocation wrote is removed, so a retry may name
        // another host class.
        retire_first_init_identity(dir.path(), true).unwrap();
        assert!(!path.exists());
        let retry = SubstrateIdentity {
            host_class: Some(UNCONFINED_HOST_CLASS.to_owned()),
            ..identity
        };
        assert!(
            publish_substrate_identity(dir.path(), &retry, false)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_profile_is_selected_only_with_a_host_class_it_declares() {
        let core = authored_profile("core");
        let hosted = select_profile_host_class("core", &core, Some("hosted")).unwrap();
        assert_eq!(hosted.host_classes().unwrap(), ["hosted"]);
        let local = select_profile_host_class("core", &core, Some("local")).unwrap();
        assert_eq!(local.host_classes().unwrap(), ["local"]);

        let missing = format!(
            "{:#}",
            select_profile_host_class("core", &core, None).unwrap_err()
        );
        assert!(
            missing.contains("explicit host class (--host-class)"),
            "{missing}"
        );
        let undeclared = format!(
            "{:#}",
            select_profile_host_class("core", &core, Some("edge")).unwrap_err()
        );
        assert!(
            undeclared.contains("does not declare host class `edge`"),
            "{undeclared}"
        );
        // A profile without a hosted variant does not run hosted.
        let contained = authored_profile("contained-workflow");
        let refused = format!(
            "{:#}",
            select_profile_host_class("contained-workflow", &contained, Some("hosted"))
                .unwrap_err()
        );
        assert!(refused.contains("it declares local"), "{refused}");
        let noncanonical = format!(
            "{:#}",
            select_profile_host_class("core", &core, Some("Hosted")).unwrap_err()
        );
        assert!(
            noncanonical.contains("not a canonical name"),
            "{noncanonical}"
        );
    }

    #[test]
    fn every_authored_profile_compiles_under_each_host_class_it_declares() {
        let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
        let directory = workspace_root().join("bundles/.ryeos/node/init/profiles");
        let mut names = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .path()
                    .file_stem()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned()
            })
            .collect::<Vec<_>>();
        names.sort();
        assert!(names.contains(&"hosted-controller".to_owned()), "{names:?}");
        for name in names {
            let profile = authored_profile(&name);
            let path = directory.join(format!("{name}.yaml"));
            profile
                .validate(&table, &path)
                .unwrap_or_else(|error| panic!("{name}: {error:#}"));
            for host_class in profile.host_classes().unwrap() {
                let selected = select_profile_host_class(&name, &profile, Some(&host_class))
                    .unwrap_or_else(|error| panic!("{name} {host_class}: {error:#}"));
                selected
                    .validated_generation(&table, &path)
                    .unwrap_or_else(|error| panic!("{name} {host_class}: {error:#}"));
            }
        }
    }

    /// Hosted profiles are single-operator nodes running pushed snapshots. A
    /// browser seat on one must not register or open a host path, nor read a
    /// live checkout; without an opened project the seat's file reads have no
    /// root. This fails if a later copy from another profile brings them back.
    #[test]
    fn hosted_profiles_give_browser_sessions_no_live_project_scopes() {
        const REFUSED: [&str; 3] = [
            "ryeos.execute.service.projects/add",
            "ryeos.execute.service.projects/open",
            "ryeos.read.project.live",
        ];
        for name in [
            "hosted-node",
            "hosted-workflow",
            "hosted-controller",
            "member",
        ] {
            let profile = authored_profile(name);
            let scopes = profile.policies["ui_browser_sessions"]["session_scopes"]
                .as_array()
                .unwrap_or_else(|| panic!("{name}: no session_scopes"))
                .iter()
                .map(|scope| scope.as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            assert!(!scopes.is_empty(), "{name}");
            for refused in REFUSED {
                assert!(
                    !scopes.iter().any(|scope| scope == refused),
                    "{name} grants browser sessions {refused}"
                );
            }
        }
    }

    /// Every shipped profile states `frame_ancestors` in its
    /// `ui_browser_sessions` section, and the section reads it at the current
    /// schema: no profile leaves the UI's frame policy to a default.
    #[test]
    fn every_shipped_profile_states_the_ui_frame_ancestors() {
        let dir = workspace_root().join("bundles/.ryeos/node/init/profiles");
        let mut checked = 0;
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|extension| extension != "yaml") {
                continue;
            }
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            let profile = authored_profile(&name);
            let section = &profile.policies["ui_browser_sessions"];
            assert!(
                section["frame_ancestors"].is_array(),
                "{name} does not state ui_browser_sessions.frame_ancestors"
            );
            assert!(
                section["page_origins"].is_array(),
                "{name} does not state ui_browser_sessions.page_origins"
            );
            assert!(
                section["preflight_max_age_secs"].is_u64(),
                "{name} does not state ui_browser_sessions.preflight_max_age_secs"
            );
            assert!(
                ryeos_node_runtime::node_policy::sections::ui_browser_sessions::parses(section),
                "{name}: ui_browser_sessions does not read at the current schema"
            );
            checked += 1;
        }
        assert!(checked >= 16, "only {checked} profiles found");
    }

    #[test]
    fn the_substrate_identity_binds_the_host_class_with_the_profile() {
        let digest = format!("sha256:{}", "1".repeat(64));
        let bound = SubstrateIdentity::new(
            digest.clone(),
            1,
            Some("core".to_owned()),
            Some("hosted".to_owned()),
        )
        .unwrap();
        let other = SubstrateIdentity::new(
            digest.clone(),
            1,
            Some("core".to_owned()),
            Some("local".to_owned()),
        )
        .unwrap();
        assert_ne!(bound.digest().unwrap(), other.digest().unwrap());
        assert!(SubstrateIdentity::new(digest.clone(), 1, Some("core".to_owned()), None).is_err());
        assert!(
            SubstrateIdentity::new(digest.clone(), 1, None, Some("hosted".to_owned())).is_err()
        );
        SubstrateIdentity::new(digest, 1, None, None).unwrap();
        let mut previous = serde_json::to_value(&bound).unwrap();
        previous["schema"] = "ryeos/substrate-identity/v1".into();
        previous.as_object_mut().unwrap().remove("host_class");
        assert!(
            serde_json::from_value::<SubstrateIdentity>(previous.clone())
                .map_err(anyhow::Error::from)
                .and_then(|identity| identity.validate())
                .is_err()
        );
    }

    #[test]
    fn run_init_refuses_an_undeclared_host_class_before_any_key() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = make_opts(&state, tmp.path());
        opts.host_class = Some("local_direct".to_owned());
        opts.substrate_identity = Some(
            SubstrateIdentity::new(
                format!("sha256:{}", "1".repeat(64)),
                1,
                Some("standard".to_owned()),
                Some("local_direct".to_owned()),
            )
            .unwrap(),
        );
        let error = format!(
            "{:#}",
            run_init(&opts).expect_err("standard declares no local_direct class")
        );
        assert!(
            error.contains("does not declare host class `local_direct`"),
            "{error}"
        );
        assert!(
            !state
                .join(".ryeos/node/operator/signing/private_key.pem")
                .exists()
        );
        assert!(!state.join(".ryeos/node/identity/private_key.pem").exists());

        let mut unbound = make_opts(&state, tmp.path());
        unbound.host_class = None;
        let error = format!(
            "{:#}",
            run_init(&unbound).expect_err("profile without a class")
        );
        assert!(error.contains("host-class binding disagrees"), "{error}");
    }

    #[test]
    fn init_refuses_to_repin_a_revoked_official_signer() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, tmp.path());
        run_init(&opts).expect("first init");

        let node = ryeos_node_runtime::identity::NodeIdentity::load(
            &ryeos_engine::roots::RuntimeRoot::new(state.clone()).node_signing_key_path(),
        )
        .unwrap();
        {
            let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
                &ryeos_node_runtime::state_lock::default_lock_path(&state),
            )
            .unwrap();
            crate::trust_registry::apply_change(
                &state,
                &lock,
                &crate::trust_registry::Actor {
                    node_key: node.signing_key(),
                    operator: "op",
                    request_digest: &"a".repeat(64),
                },
                &crate::trust_registry::Change::Revoke {
                    fingerprint: OFFICIAL_PUBLISHER_FP.to_owned(),
                },
            )
            .expect("revoke the official signer");
        }

        let error = format!("{:#}", run_init(&opts).expect_err("init must refuse"));
        assert!(error.contains("trust_signer_revoked"), "{error}");
        assert!(error.contains(OFFICIAL_PUBLISHER_FP), "{error}");
        let registry = TrustStore::load_node_registry(&state).unwrap();
        assert_eq!(
            registry.signer(OFFICIAL_PUBLISHER_FP).unwrap().status,
            ryeos_engine::trust::SignerStatus::Revoked,
            "the refusal must leave the revocation in place"
        );
    }

    #[test]
    fn run_init_records_the_selected_host_class_in_the_binding_and_the_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let report = run_init(&make_opts(&state, tmp.path())).expect("init full");
        assert_eq!(report.host_class.as_deref(), Some("local"));
        assert_eq!(
            report.substrate_identity.host_class.as_deref(),
            Some("local")
        );
        assert_eq!(
            load_verified_substrate_identity(&state)
                .unwrap()
                .host_class
                .as_deref(),
            Some("local")
        );
        let trust = TrustStore::load_node_registry(&state).unwrap();
        let snapshot = ryeos_node_runtime::node_policy::load_snapshot(
            &state,
            &trust,
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )
        .unwrap();
        let isolation = snapshot
            .require::<ryeos_engine::isolation::IsolationPolicy>()
            .unwrap();
        assert_eq!(isolation.host_class, "local");

        // The class of an initialized node does not change on re-init.
        let mut other = make_opts(&state, tmp.path());
        other.host_class = Some("hosted".to_owned());
        other.substrate_identity = None;
        let error = format!("{:#}", run_init(&other).unwrap_err());
        assert!(
            error.contains("a node's host class does not change"),
            "{error}"
        );
    }

    #[test]
    fn run_init_installs_the_hosted_node_profile_as_core_only() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        copy_dir_recursive(&workspace_root().join("bundles/core"), &source.join("core"))
            .expect("copy core bundle");
        copy_dir_recursive(
            &workspace_root().join("bundles/central-auth"),
            &source.join("central-auth"),
        )
        .expect("copy central-auth bundle");
        copy_dir_recursive(
            &workspace_root().join("bundles/node-profiles"),
            &source.join("node-profiles"),
        )
        .expect("copy node-profiles bundle");
        copy_source_seed(&source);

        let state = tmp.path().join("state");
        let opts = InitOptions {
            app_root: state.to_path_buf(),
            bind: None,
            uds_path: None,
            source_dir: source,
            trust_files: vec![dev_trust_file()],
            node_profile: Some("hosted-node".to_owned()),
            host_class: Some("hosted".to_owned()),
            substrate_identity: Some(
                SubstrateIdentity::new(
                    format!("sha256:{}", "1".repeat(64)),
                    1,
                    Some("hosted-node".to_owned()),
                    Some("hosted".to_owned()),
                )
                .unwrap(),
            ),
            replace_node_policy_generation: false,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        };

        let report = run_init(&opts).expect("init hosted-node profile");
        assert_eq!(
            report.bundles_installed,
            vec!["core".to_string(), "node-profiles".to_string()]
        );
        assert!(state.join(".ryeos/bundles/core/.ryeos").is_dir());
        assert!(state.join(".ryeos/node/bundles/core.yaml").exists());
        for name in ["knowledge", "directive", "graph", "ryeos-docs"] {
            assert!(
                !state.join(".ryeos/bundles").join(name).exists(),
                "hosted-node init proof must not install {name}"
            );
        }
    }

    #[test]
    fn run_init_creates_keys_and_pins_platform() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let report = run_init(&make_opts(&state, &user)).expect("init");
        assert_eq!(report.official_publisher_pinned, OFFICIAL_PUBLISHER_FP);
        assert!(state.join(".ryeos/node/identity/private_key.pem").exists());
        assert!(state.join(".ryeos/node/vault").is_dir());
        assert!(
            state
                .join(".ryeos/node/operator/signing/private_key.pem")
                .exists()
        );
        let registry = TrustStore::load_node_registry(&state).expect("node signer registry");
        let official = registry
            .signer(OFFICIAL_PUBLISHER_FP)
            .expect("official publisher record");
        assert_eq!(official.role, ryeos_engine::trust::SignerRole::Publisher);
        assert_eq!(
            official.scope,
            ryeos_engine::trust::SignerScope::publisher_default()
        );
        let node_fp = registry.node_fingerprint().expect("node root");
        assert!(
            registry.signer(&node_fp).is_none(),
            "the node key is the implicit root and has no record"
        );
        let view = crate::trust_registry::load_view(&state).expect("cross-checked registry");
        assert_eq!(view.chain.len(), view.records.len());
        let config =
            ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
                app_root: Some(state.clone()),
                ..Default::default()
            })
            .expect("load init-owned bootstrap config");
        assert_eq!(config.app_root, state);
        assert!(state.join(".ryeos/node/config.yaml").is_file());
    }

    #[test]
    fn init_creates_a_separate_authoring_key_pinned_with_no_kinds() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let first = run_init(&make_opts(&state, &user)).expect("init");
        let root = ryeos_engine::roots::RuntimeRoot::new(state.clone());
        let key_path = root.authoring_signing_key_path();
        assert_eq!(
            key_path,
            state.join(".ryeos/node/authoring/signing/private_key.pem")
        );
        let authoring = lillux::crypto::load_signing_key(&key_path).expect("authoring key");
        let fingerprint = compute_fingerprint(&authoring.public_key());
        assert_eq!(first.authoring_key_fingerprint, fingerprint);
        assert_ne!(first.authoring_key_fingerprint, first.node_key_fingerprint);
        assert_ne!(first.authoring_key_fingerprint, first.user_key_fingerprint);

        let registry = TrustStore::load_node_registry(&state).expect("registry");
        let record = registry.signer(&fingerprint).expect("authoring record");
        assert_eq!(record.role, ryeos_engine::trust::SignerRole::Authoring);
        assert_eq!(record.status, ryeos_engine::trust::SignerStatus::Active);
        assert_eq!(
            record.scope,
            ryeos_engine::trust::SignerScope::authoring_default()
        );
        assert!(record.scope.kinds.is_empty(), "no kind is admitted");

        let second = run_init(&make_opts(&state, &user)).expect("init again");
        assert_eq!(second.authoring_key_fingerprint, fingerprint);
    }

    #[test]
    fn operator_rotation_replaces_the_operator_and_the_node_still_verifies() {
        use crate::key_rotation::{
            RotatedKey, RotationRequest, install_staged_key, prepare_rotation_stating, rotate,
        };
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let first = run_init(&make_opts(&state, &user)).expect("init");
        let old_fp = first.user_key_fingerprint.clone();
        let root = ryeos_engine::roots::RuntimeRoot::new(state.clone());
        let node = ryeos_node_runtime::identity::NodeIdentity::load(&root.node_signing_key_path())
            .unwrap();
        let grants = crate::offline_operation::authorized_keys_dir(&state);
        let old_grant = grants.join(format!("{old_fp}.toml"));
        // Init wrote the operator's genesis grant; the rotation replaces it.
        let old_key = lillux::crypto::load_signing_key(&root.operator_signing_key_path()).unwrap();
        let old_pem = std::fs::read(root.operator_signing_key_path()).unwrap();
        assert!(old_grant.exists());

        // The genesis grant states where its key is held, so the succession
        // statement states the new key's: on the operator's own device.
        let prepared = prepare_rotation_stating(
            &state,
            RotatedKey::Operator,
            Some(ryeos_engine::trust::KeyCustody::File),
        )
        .expect("prepare");
        assert_eq!(prepared.old_fingerprint, old_fp);
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        let statement = String::from_utf8(prepared.statement.clone()).unwrap();
        // The operator's own request is what the node's documents carry.
        let request = crate::offline_operation::contract::SignedRequest::sign(
            crate::offline_operation::contract::RequestBody {
                schema: crate::offline_operation::contract::REQUEST_SCHEMA.to_owned(),
                node_fingerprint: node.fingerprint().to_owned(),
                signer_fingerprint: old_fp.clone(),
                signer_grant_digest: None,
                signer_origin_site_id: None,
                operation: "node.operator.rotate".to_owned(),
                arguments: serde_json::json!({}),
                inputs: BTreeMap::new(),
                expected_result: BTreeMap::new(),
                precondition: BTreeMap::new(),
                issued_at: lillux::time::iso8601_now(),
                not_after: lillux::time::iso8601_from_unix_secs(
                    lillux::time::unix_secs_now() + 3600,
                ),
            },
            &old_key,
        )
        .unwrap();
        let request_digest = request.digest().unwrap();
        let signer = crate::apply_authority::DocumentSigner::Request {
            node: node.signing_key(),
            request: &request,
        };
        let result = rotate(
            RotatedKey::Operator,
            RotationRequest {
                app_root: &state,
                state_lock: &lock,
                node_key: node.signing_key(),
                request_digest: &request_digest,
                signer_fingerprint: &old_fp,
                signer,
                statement: &statement,
                genesis: prepared.genesis.as_deref(),
            },
        )
        .expect("rotate");
        drop(lock);
        assert_eq!(result["already_rotated"], false);
        // The node never installed the new private key: that is the
        // operator's step, and until then the old key is still in place.
        assert_eq!(
            compute_fingerprint(
                &lillux::crypto::load_signing_key(&root.operator_signing_key_path())
                    .unwrap()
                    .public_key()
            ),
            old_fp
        );
        install_staged_key(&state, RotatedKey::Operator).expect("operator installs its key");
        // The completion the node resealed was signed by the node under the
        // request, not by any operator key.
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(init_completion_path(&state)).unwrap()).unwrap();
        assert_eq!(
            document["body"]["authority"]["signed_by"],
            "node_under_request"
        );
        assert_eq!(
            document["body"]["authority"]["request_digest"],
            serde_json::json!(request_digest)
        );
        assert!(!crate::key_rotation::staged_key_is_the_applied_operator(&state).unwrap());

        // The new key is installed and is not the old one.
        let installed = lillux::crypto::load_signing_key(&root.operator_signing_key_path())
            .expect("installed operator");
        let new_fp = compute_fingerprint(&installed.public_key());
        assert_eq!(new_fp, prepared.new_fingerprint);
        assert_ne!(new_fp, old_fp);
        assert!(!root.operator_dir().join("rotation").exists());

        // The registry retires the old key and activates the new one.
        let registry = TrustStore::load_node_registry(&state).expect("registry");
        let old = registry.signer(&old_fp).expect("old record");
        let new = registry.signer(&new_fp).expect("new record");
        assert_eq!(old.status, ryeos_engine::trust::SignerStatus::Retired);
        assert_eq!(new.status, ryeos_engine::trust::SignerStatus::Active);
        assert_eq!(new.role, ryeos_engine::trust::SignerRole::Operator);
        assert!(registry.is_trusted(&old_fp), "a retired key still verifies");

        // The init completion names the new operator and still verifies.
        let completion = verify_init_completion(&state)
            .expect("completion verifies")
            .expect("completion present");
        assert_eq!(completion.operator_fingerprint, new_fp);

        // The grant is re-issued under the new key and the old one is gone.
        assert!(!old_grant.exists(), "the retired key's grant is removed");
        let grant =
            ryeos_node_runtime::identity::load_verified_authorized_key(&new_fp, &grants, &node)
                .unwrap()
                .expect("new operator grant");
        assert_eq!(
            grant.expires_at,
            ryeos_node_runtime::identity::GrantExpiry::None
        );
        assert_eq!(grant.authorized_by.principal, format!("fp:{old_fp}"));
        assert_eq!(
            grant.authorized_by.request_digest.as_deref(),
            Some(request_digest.as_str())
        );

        // Running the same request again changes nothing.
        let again = rotate(
            RotatedKey::Operator,
            RotationRequest {
                app_root: &state,
                state_lock: &ryeos_node_runtime::state_lock::StateLock::acquire(
                    &ryeos_node_runtime::state_lock::default_lock_path(&state),
                )
                .unwrap(),
                node_key: node.signing_key(),
                request_digest: &request_digest,
                signer_fingerprint: &old_fp,
                signer,
                statement: &statement,
                genesis: prepared.genesis.as_deref(),
            },
        )
        .expect("rerun");
        assert_eq!(again["already_rotated"], true);

        // A later init by the new key passes: its grant holds the act.
        let later = run_init(&make_opts(&state, &user)).expect("init after rotation");
        assert_eq!(later.user_key_fingerprint, new_fp);

        // A later init by the retired key is refused: it holds no grant now,
        // and the completion stays the one the new key signed.
        let key_path = root.operator_signing_key_path();
        let new_pem = std::fs::read(&key_path).unwrap();
        let before = std::fs::read(init_completion_path(&state)).unwrap();
        std::fs::write(&key_path, &old_pem).unwrap();
        let refused = run_init(&make_opts(&state, &user)).expect_err("the retired key");
        std::fs::write(&key_path, &new_pem).unwrap();
        // The rotated operator genesis names the new key, so the retired key
        // standing on the volume is refused before its grant is asked.
        assert!(
            format!("{refused:#}").contains("operator_key_stray_on_volume"),
            "{refused:#}"
        );
        assert_eq!(std::fs::read(init_completion_path(&state)).unwrap(), before);
        assert!(
            !old_grant.exists(),
            "no grant is written for the retired key"
        );
        verify_init_completion(&state)
            .expect("the completion still verifies")
            .expect("completion present");
    }

    #[test]
    fn operator_genesis_rotation_names_the_predecessor_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let app_root = tmp.path();
        let old = Ed25519SigningKey::from_seed(&[1u8; 32]);
        let new = Ed25519SigningKey::from_seed(&[2u8; 32]);
        let old_fp = compute_fingerprint(&old.public_key());
        let new_fp = compute_fingerprint(&new.public_key());
        ensure_operator_genesis(app_root, &old, &old_fp, None, true, None).unwrap();
        let path =
            ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_genesis_path();
        let original: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();

        // The operator's process signs the new genesis; the node installs it
        // after checking it against the new public key alone.
        let genesis = build_rotated_operator_genesis(app_root, &new, &old_fp).unwrap();
        install_rotated_operator_genesis(app_root, &genesis, &new.public_key(), &old_fp).unwrap();
        let rotated: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(rotated["operator_fingerprint"], new_fp);
        assert_eq!(rotated["predecessor_fingerprint"], old_fp);
        assert_eq!(rotated["predecessor_created_at"], original["created_at"]);
        // The new genesis is accepted for the new key and refused for the old.
        ensure_operator_genesis(app_root, &new, &new_fp, None, false, None).unwrap();
        assert!(ensure_operator_genesis(app_root, &old, &old_fp, None, false, None).is_err());

        let bytes = std::fs::read(&path).unwrap();
        install_rotated_operator_genesis(app_root, &genesis, &new.public_key(), &old_fp).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "rerun changes nothing"
        );
    }

    #[test]
    fn a_rotated_genesis_the_new_key_did_not_sign_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let app_root = tmp.path();
        let old = Ed25519SigningKey::from_seed(&[1u8; 32]);
        let new = Ed25519SigningKey::from_seed(&[2u8; 32]);
        let other = Ed25519SigningKey::from_seed(&[3u8; 32]);
        let old_fp = compute_fingerprint(&old.public_key());
        ensure_operator_genesis(app_root, &old, &old_fp, None, true, None).unwrap();
        // Signed by a key that is not the succession's new key.
        let forged = build_rotated_operator_genesis(app_root, &new, &old_fp).unwrap();
        let error =
            install_rotated_operator_genesis(app_root, &forged, &other.public_key(), &old_fp)
                .unwrap_err();
        assert!(format!("{error:#}").contains("does not name the new operator"));
        let mut tampered: serde_json::Value = serde_json::from_slice(&forged).unwrap();
        tampered["display_name"] = "other".into();
        let error = install_rotated_operator_genesis(
            app_root,
            &serde_json::to_vec(&tampered).unwrap(),
            &new.public_key(),
            &old_fp,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("not signed by the new operator key"));
    }

    #[test]
    fn run_init_generates_vault_keypair() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let report = run_init(&make_opts(&state, &user)).expect("init");
        let vault_priv = state.join(".ryeos/node/vault/private_key.pem");
        let vault_pub = state.join(".ryeos/node/vault/public_key.pem");
        assert!(vault_priv.exists(), "vault private key must exist");
        assert!(vault_pub.exists(), "vault public key must exist");
        let sk = lillux::vault::read_secret_key(&vault_priv).unwrap();
        assert_eq!(
            report.vault_pubkey_fingerprint,
            sk.public_key().fingerprint()
        );
        assert_eq!(report.vault_pubkey_fingerprint.len(), 64);
        let env = lillux::vault::seal(&sk.public_key(), b"hello").unwrap();
        let out = lillux::vault::open(&sk, &env).unwrap();
        assert_eq!(out, b"hello");
    }

    #[test]
    fn run_init_vault_key_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let opts = make_opts(&state, &user);
        let r1 = run_init(&opts).expect("init #1");
        let r2 = run_init(&opts).expect("init #2");
        assert_eq!(
            r1.vault_pubkey_fingerprint, r2.vault_pubkey_fingerprint,
            "vault key must persist across reinits"
        );
    }

    #[test]
    fn run_init_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let opts = make_opts(&state, &user);
        let r1 = run_init(&opts).expect("init #1");
        let genesis_path = state.join(".ryeos/node/operator/genesis.json");
        let genesis = fs::read(&genesis_path).expect("operator genesis #1");
        let r2 = run_init(&opts).expect("init #2");
        assert_eq!(r1.user_key_fingerprint, r2.user_key_fingerprint);
        assert_eq!(r1.node_key_fingerprint, r2.node_key_fingerprint);
        assert_eq!(r1.bundles_installed, r2.bundles_installed);
        assert_eq!(
            genesis,
            fs::read(genesis_path).expect("operator genesis #2"),
            "reinitialization must not rewrite operator genesis"
        );
    }

    #[test]
    fn reinit_refuses_to_invalidate_a_binding_it_does_not_strand() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("init #1");
        let completion = fs::read(init_completion_path(&state)).expect("completion #1");

        // The node pins nothing, so no replacement strands anything: naming a
        // binding to invalidate is refused before any installed tree moves.
        let mut named = make_opts(&state, &tmp.path().join("home"));
        named.invalidate_bindings = vec![
            ryeos_app::node_config::coherence::BindingRef::parse(
                "runtime_snapshot_production/render-snapshot",
            )
            .unwrap(),
        ];
        let error = run_init(&named).expect_err("unstranded override refused");
        let refusal = error
            .chain()
            .find_map(|cause| {
                cause.downcast_ref::<ryeos_app::node_config::coherence::ReplacementBindingRefusal>()
            })
            .unwrap_or_else(|| panic!("typed refusal: {error:#}"));
        assert_eq!(
            refusal.code,
            ryeos_app::node_config::coherence::INVALIDATED_BINDING_NOT_STRANDED
        );
        assert_eq!(
            fs::read(init_completion_path(&state)).expect("completion kept"),
            completion,
            "a refused replacement leaves the completion record in place"
        );

        let report = run_init(&opts).expect("init #2 without overrides");
        assert!(report.invalidated_bindings.is_empty());
    }

    #[test]
    fn substrate_identity_survives_restart_and_is_completion_bound() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initialize substrate identity");

        let first = load_verified_substrate_identity(&state).expect("offline verified load");
        assert_eq!(first.image_digest, format!("sha256:{}", "1".repeat(64)));
        assert_eq!(first.protocol, 1);
        assert_eq!(first.node_profile.as_deref(), Some("standard"));
        assert!(
            verify_init_completion(&state)
                .unwrap()
                .unwrap()
                .completion_digest
                .len()
                == 64
        );

        let path = substrate_identity_path(&state);
        let mut tampered: SubstrateIdentity =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        tampered.protocol = 2;
        fs::write(&path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
        let error = load_verified_substrate_identity(&state)
            .expect_err("restart must reject substrate identity tampering");
        assert!(format!("{error:#}").contains("signed init completion"));
    }

    /// `node reset policy-generation` needs the substrate image digest exactly
    /// when the node's policy generation no longer loads, and verification of
    /// the completion loads that generation first. The recorded identity is
    /// used only then; a node whose generation loads keeps the verification
    /// error.
    #[test]
    fn policy_reset_reads_the_recorded_identity_only_when_the_generation_does_not_load() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initialize");
        let expected = format!("sha256:{}", "1".repeat(64));

        assert_eq!(
            load_substrate_identity_for_policy_reset(&state)
                .unwrap()
                .image_digest,
            expected
        );

        let identity_path = substrate_identity_path(&state);
        let original = fs::read(&identity_path).unwrap();
        let mut tampered: SubstrateIdentity = serde_json::from_slice(&original).unwrap();
        tampered.protocol = 2;
        fs::write(
            &identity_path,
            serde_json::to_vec_pretty(&tampered).unwrap(),
        )
        .unwrap();
        let error = load_substrate_identity_for_policy_reset(&state)
            .expect_err("a tampered identity under a loading generation is refused");
        assert!(format!("{error:#}").contains("signed init completion"));
        fs::write(&identity_path, original).unwrap();

        let directory = ryeos_node_runtime::node_policy::generation::policy_directory(&state);
        let section = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "yaml"))
            .expect("a policy section");
        let mut bytes = fs::read(&section).unwrap();
        bytes.extend_from_slice(b"\n# damaged\n");
        fs::write(&section, bytes).unwrap();
        assert!(load_verified_substrate_identity(&state).is_err());
        let refusal = load_substrate_identity_for_policy_reset(&state)
            .expect_err("an unverified recorded identity is never used unseen");
        let text = format!("{refusal:#}");
        assert!(
            text.contains("unverified") && text.contains("release image"),
            "the refusal labels the record unverified and names what to compare it with: {text}"
        );
        assert!(
            text.contains(&expected),
            "the refusal names the recorded digest"
        );
        assert!(text.contains("--substrate-image-digest"));
        assert_eq!(
            load_recorded_substrate_identity(&state)
                .unwrap()
                .image_digest,
            expected
        );
    }

    #[test]
    fn init_completion_fences_in_progress_init_and_bundle_reconciliation() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let opts = make_opts(&state, &user);
        run_init(&opts).expect("initial generation");
        assert!(verify_init_completion(&state).unwrap().is_some());

        invalidate_init_completion(&state).expect("open init transaction");
        assert!(verify_init_completion(&state).unwrap().is_none());
        run_init(&opts).expect("complete replacement after interrupted init");
        assert!(verify_init_completion(&state).unwrap().is_some());

        let node_key = Ed25519SigningKey::from_pkcs8_pem(
            &fs::read_to_string(state.join(".ryeos/node/identity/private_key.pem")).unwrap(),
        )
        .unwrap();
        let lock =
            ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(&state).unwrap();
        let transaction =
            ryeos_app::bundle_transaction::BundleMutationTransaction::acquire(&lock, "knowledge")
                .unwrap();
        transaction.begin_remove().unwrap();
        assert!(verify_init_completion(&state).unwrap().is_some());
        drop(transaction);
        drop(lock);
        let repaired =
            ryeos_app::bundle_transaction::reconcile_all_bundle_transactions(&state, &node_key)
                .unwrap();
        assert_eq!(repaired.len(), 1);
        let error = verify_init_completion(&state)
            .expect_err("reconciled mutation must invalidate the prior whole-init fence");
        assert!(
            format!("{error:#}").contains("bundle registrations differ"),
            "{error:#}"
        );
    }

    /// Rewrite the installed `ui_browser_sessions` section as a node signed it
    /// at schema 5, which had no `max_art_grants`.
    fn install_schema_five_browser_session_policy(state: &Path) {
        let trust_store = TrustStore::load_node_registry(state).expect("node trust store");
        let current = ryeos_node_runtime::node_policy::generation::load_policy_generation(
            state,
            &trust_store,
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )
        .expect("current policy generation");
        let mut body = current.policies()["ui_browser_sessions"].clone();
        body["schema"] = serde_json::json!(5);
        body.as_object_mut().unwrap().remove("max_art_grants");
        let identity = ryeos_node_runtime::identity::NodeIdentity::load(
            &state.join(".ryeos/node/identity/private_key.pem"),
        )
        .expect("node identity");
        let path = state.join(".ryeos/node/policies/ui_browser_sessions.yaml");
        fs::remove_file(&path).unwrap();
        fs::write(
            &path,
            ryeos_node_runtime::node_document::render_signed_item(
                "ui_browser_sessions",
                "policy",
                &body,
                &identity,
            )
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn a_schema_five_browser_session_policy_refuses_start_with_the_exact_cure() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial generation");
        install_schema_five_browser_session_policy(&state);

        let error = verify_init_completion(&state)
            .expect_err("a schema-5 browser-session section does not load");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains(
                "ryeos node reset policy-generation --node-profile standard --host-class local"
            ) && rendered.contains("--confirm")
                && rendered.contains("`ui_browser_sessions`")
                && rendered.contains("schema 5")
                && rendered.contains("schema 8"),
            "{rendered}"
        );

        // The command it names, as the operator runs it, restores the node.
        let reset = capacity_replacement(&state, &["ui_browser_sessions"]);
        run_init(&reset).expect("the named replacement completes");
        verify_init_completion(&state)
            .expect("the replaced generation verifies")
            .expect("replacement completion");
    }

    #[test]
    fn stopped_policy_update_advances_the_whole_init_commit_point() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let opts = make_opts(&state, &user);
        run_init(&opts).expect("initial generation");

        let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .expect("stopped-node authority");
        let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
        let trust_store = TrustStore::load_node_registry(&state).expect("current node trust store");
        let current = ryeos_node_runtime::node_policy::generation::load_policy_generation(
            &state,
            &trust_store,
            &table,
        )
        .expect("current policy generation");
        let mut policies = current.policies().clone();
        policies.insert(
            "ingest_ignore".to_owned(),
            serde_json::json!({"schema": 2, "patterns": ["*.trace"]}),
        );
        let update = current
            .prepare_replacement(&table, policies, Path::new("operator-policy.yaml"))
            .expect("prepared policy replacement");
        let replacement_digest = update.generation().digest().to_owned();
        let identity = ryeos_node_runtime::identity::NodeIdentity::load(
            &state.join(".ryeos/node/identity/private_key.pem"),
        )
        .expect("node identity");
        ryeos_node_runtime::node_policy::generation::publish_policy_update(
            &state,
            &update,
            &identity,
            &trust_store,
            &state_lock,
        )
        .expect("publish replacement policy");

        let error = verify_init_completion(&state)
            .expect_err("preceding whole-init commit must not admit the new policy generation");
        assert!(
            format!("{error:#}").contains("node policy generation differs"),
            "{error:#}"
        );
        seal_init_completion_after_policy_update(
            &state,
            &replacement_digest,
            &state_lock,
            crate::apply_authority::DocumentSigner::Node(identity.signing_key()),
        )
        .expect("advance whole-init commit point");
        let completion = verify_init_completion(&state)
            .expect("verify replacement commit")
            .expect("replacement completion");
        assert_eq!(completion.policy_generation_digest, replacement_digest);
    }

    #[test]
    fn a_policy_generation_for_another_host_class_is_refused_even_when_sealed() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial generation");

        let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .expect("stopped-node authority");
        let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
        let trust_store = TrustStore::load_node_registry(&state).expect("current node trust store");
        let current = ryeos_node_runtime::node_policy::generation::load_policy_generation(
            &state,
            &trust_store,
            &table,
        )
        .expect("current policy generation");
        // The same isolation policy, declared for `hosted` on a node whose
        // signed identity binds `local`.
        let mut policies = current.policies().clone();
        let classes = policies
            .get_mut("isolation")
            .and_then(|body| body.pointer_mut("/policy/host_classes"))
            .and_then(serde_json::Value::as_object_mut)
            .expect("isolation host classes");
        let local = classes.remove("local").expect("the node's local class");
        classes.insert("hosted".to_owned(), local);
        let update = current
            .prepare_replacement(&table, policies, Path::new("operator-policy.yaml"))
            .expect("the reclassed generation compiles on its own");
        let identity = ryeos_node_runtime::identity::NodeIdentity::load(
            &state.join(".ryeos/node/identity/private_key.pem"),
        )
        .expect("node identity");
        ryeos_node_runtime::node_policy::generation::publish_policy_update(
            &state,
            &update,
            &identity,
            &trust_store,
            &state_lock,
        )
        .expect("publish reclassed policy");
        seal_init_completion_after_policy_update(
            &state,
            update.generation().digest(),
            &state_lock,
            crate::apply_authority::DocumentSigner::Node(identity.signing_key()),
        )
        .expect("seal the reclassed generation");

        let refused = format!(
            "{:#}",
            verify_init_completion(&state).expect_err("a reclassed node must not verify")
        );
        assert!(
            refused.contains("for host class `hosted`")
                && refused.contains("initialized under host class `local`"),
            "{refused}"
        );
        assert!(load_verified_substrate_identity(&state).is_err());
    }

    #[test]
    fn reinit_admits_the_prospective_generation_without_decoding_the_predecessor() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let opts = make_opts(&state, &user);
        run_init(&opts).expect("initial generation");

        let installed_manifest = state.join(".ryeos/bundles/core/.ryeos/manifest.yaml");
        let predecessor = fs::read_to_string(&installed_manifest).expect("installed manifest");
        let obsolete = predecessor.replacen(
            "runtime_authority:\n",
            "runtime_authority:\n  predecessor_only_authority: []\n",
            1,
        );
        assert_ne!(obsolete, predecessor, "fixture must alter the closed wire");
        fs::write(&installed_manifest, obsolete).expect("write obsolete predecessor manifest");

        run_init(&opts).expect("prospective generation must replace obsolete predecessor");
        assert_eq!(
            fs::read(&installed_manifest).expect("replaced installed manifest"),
            fs::read(workspace_root().join("bundles/core/.ryeos/manifest.yaml"))
                .expect("current source manifest")
        );
    }

    #[test]
    fn run_init_preserves_the_existing_node_policy_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let opts = make_opts(&state, &user);
        let _ = run_init(&opts).expect("init #1");

        let policy_dir = state.join(".ryeos/node/policies");
        let before = fs::read_dir(&policy_dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect::<std::collections::BTreeMap<_, _>>();

        run_init(&opts).expect("init #2");
        let after = fs::read_dir(&policy_dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(after, before, "reinit must not reseed node policy");
    }

    #[test]
    fn a_policy_replacement_rerun_after_a_crash_reproduces_the_pinned_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial standard generation");
        let source = workspace_root().join("bundles");
        let pinned = prospective_replacement_policy_digest(
            &state,
            &source,
            "standard-central-auth",
            "local",
            &[dev_trust_file()],
            &Default::default(),
        )
        .expect("the generation the seed would install");
        let replacement = InitOptions {
            app_root: state.clone(),
            bind: None,
            uds_path: None,
            source_dir: source,
            trust_files: vec![dev_trust_file()],
            node_profile: Some("standard-central-auth".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: None,
            replace_node_policy_generation: true,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        };
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        // A pin the seed would not install refuses before anything changes.
        let before = verify_init_completion(&state).unwrap().unwrap();
        let wrong = "0".repeat(64);
        let error = run_init_under_lock(
            &replacement,
            &lock,
            Some(&wrong),
            InitAuthority::OperatorProcess,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("nothing was changed"),
            "{error:#}"
        );
        assert_eq!(
            verify_init_completion(&state)
                .unwrap()
                .unwrap()
                .policy_generation_digest,
            before.policy_generation_digest
        );

        run_init_under_lock(
            &replacement,
            &lock,
            Some(&pinned),
            InitAuthority::OperatorProcess,
        )
        .expect("replacement");
        let first = verify_init_completion(&state).unwrap().unwrap();
        assert_eq!(first.policy_generation_digest, pinned);
        // The node died before the receipt: the completion is gone and the same
        // request runs again, to the same generation.
        invalidate_init_completion(&state).unwrap();
        run_init_under_lock(
            &replacement,
            &lock,
            Some(&pinned),
            InitAuthority::OperatorProcess,
        )
        .expect("rerun");
        let second = verify_init_completion(&state).unwrap().unwrap();
        assert_eq!(second.policy_generation_digest, pinned);
    }

    /// A policy replacement and its init re-run write the signed policy
    /// generation and the onboarding records, and nothing else under the node
    /// config directory: a node's own directive `limits` caps, set there by the
    /// operator, are byte-identical afterwards.
    #[test]
    fn a_policy_replacement_leaves_the_node_config_limits_caps_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial standard generation");

        let limits_dir = state.join(".ryeos/config/directive-runtime");
        fs::create_dir_all(&limits_dir).unwrap();
        let limits = limits_dir.join("limits.yaml");
        let planted: &[u8] = b"limits:\n  turns: 7\n  tokens: 12345\n  spend_usd: 0.5\n";
        fs::write(&limits, planted).unwrap();

        let source = workspace_root().join("bundles");
        let pinned = prospective_replacement_policy_digest(
            &state,
            &source,
            "standard-central-auth",
            "local",
            &[dev_trust_file()],
            &Default::default(),
        )
        .expect("the generation the seed would install");
        let replacement = InitOptions {
            app_root: state.clone(),
            bind: None,
            uds_path: None,
            source_dir: source,
            trust_files: vec![dev_trust_file()],
            node_profile: Some("standard-central-auth".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: None,
            replace_node_policy_generation: true,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        };
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        run_init_under_lock(
            &replacement,
            &lock,
            Some(&pinned),
            InitAuthority::OperatorProcess,
        )
        .expect("replacement");
        // The init re-run of the same request, as after an interrupted apply.
        invalidate_init_completion(&state).unwrap();
        run_init_under_lock(
            &replacement,
            &lock,
            Some(&pinned),
            InitAuthority::OperatorProcess,
        )
        .expect("init re-run");

        assert_eq!(fs::read(&limits).unwrap(), planted);
        let entries = fs::read_dir(&limits_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries, [std::ffi::OsString::from("limits.yaml")]);
    }

    /// The `native_capacity` member of the node's installed policy generation.
    fn installed_native_capacity(state: &Path) -> serde_json::Value {
        let trust = TrustStore::load_node_registry(state).expect("node trust");
        ryeos_node_runtime::node_policy::generation::load_policy_generation(
            state,
            &trust,
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )
        .expect("installed policy generation")
        .policies()
        .get(ryeos_node_runtime::node_policy::sections::native_capacity::SECTION_NAME)
        .cloned()
        .expect("native_capacity member")
    }

    fn as_capacity_policy(
        body: &serde_json::Value,
    ) -> ryeos_node_runtime::node_policy::sections::native_capacity::NodeNativeCapacityPolicy {
        serde_json::from_value(body.clone()).expect("native_capacity body")
    }

    /// The capacity policy the sealed init completion binds.
    fn bound_capacity_policy(
        state: &Path,
    ) -> ryeos_node_runtime::node_policy::sections::native_capacity::NodeNativeCapacityPolicy {
        let completion = verify_init_completion(state)
            .expect("verify init completion")
            .expect("sealed init completion");
        as_capacity_policy(
            &serde_json::to_value(&completion.capacity_account).expect("binding")["policy"],
        )
    }

    /// What `policy-apply native_capacity` does: amend the issuance, publish
    /// the generation with the section recorded as operator-applied, reseal.
    fn operator_applies_native_capacity(
        state: &Path,
        lock: &ryeos_node_runtime::state_lock::StateLock,
        body: serde_json::Value,
    ) {
        let trust = TrustStore::load_node_registry(state).expect("node trust");
        let update =
            ryeos_node_runtime::node_policy::generation::prepare_policy_member_replacement(
                state,
                &trust,
                &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
                "local",
                ryeos_node_runtime::node_policy::sections::native_capacity::SECTION_NAME,
                body.clone(),
                Path::new("test-policy-apply"),
            )
            .expect("prepare the native_capacity member replacement");
        let (operator, _, _) = load_or_create_operator_key(
            &state.join(".ryeos/node/operator/signing/private_key.pem"),
            None,
        )
        .expect("operator key");
        // The node's own operator, judged against the grant init wrote, so
        // the node seals what it signs.
        let amending = crate::apply_authority::judge_key(state, &operator, AMENDMENT_OPERATION)
            .expect("the operator's grant holds the amendment");
        crate::native_capacity::amend_capacity_policy(
            crate::native_capacity::CapacityPolicyAmendmentRequest {
                app_root: state,
                state_lock: lock,
                signer: crate::apply_authority::DocumentSigner::Key(&amending),
                policy: &as_capacity_policy(&body),
                reason: "operator applies native_capacity",
                command: "test policy-apply native_capacity",
            },
        )
        .expect("amend the issuance");
        let identity = ryeos_node_runtime::identity::NodeIdentity::load(
            &state.join(".ryeos/node/identity/private_key.pem"),
        )
        .expect("node identity");
        ryeos_node_runtime::node_policy::generation::publish_policy_update(
            state, &update, &identity, &trust, lock,
        )
        .expect("publish the operator generation");
        seal_init_completion_after_policy_update(
            state,
            update.generation().digest(),
            lock,
            crate::apply_authority::DocumentSigner::Key(
                &crate::apply_authority::judge_key(state, &operator, COMPLETION_OPERATION)
                    .expect("the operator's grant holds the completion"),
            ),
        )
        .expect("reseal");
    }

    /// A request the operator signed for this node, as the daemon would
    /// apply it.
    fn operator_request(
        node: &ryeos_node_runtime::identity::NodeIdentity,
        operator: &Ed25519SigningKey,
        operation: &str,
    ) -> crate::offline_operation::contract::SignedRequest {
        crate::offline_operation::contract::SignedRequest::sign(
            crate::offline_operation::contract::RequestBody {
                schema: crate::offline_operation::contract::REQUEST_SCHEMA.to_owned(),
                node_fingerprint: node.fingerprint().to_owned(),
                signer_fingerprint: compute_fingerprint(&operator.public_key()),
                signer_grant_digest: None,
                signer_origin_site_id: None,
                operation: operation.to_owned(),
                arguments: serde_json::json!({}),
                inputs: BTreeMap::new(),
                expected_result: BTreeMap::new(),
                precondition: BTreeMap::new(),
                issued_at: lillux::time::iso8601_now(),
                not_after: lillux::time::iso8601_from_unix_secs(
                    lillux::time::unix_secs_now() + 3600,
                ),
            },
            operator,
        )
        .unwrap()
    }

    fn capacity_replacement(state: &Path, reset: &[&str]) -> InitOptions {
        InitOptions {
            app_root: state.to_path_buf(),
            bind: None,
            uds_path: None,
            source_dir: workspace_root().join("bundles"),
            trust_files: vec![dev_trust_file()],
            node_profile: Some("standard".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: None,
            replace_node_policy_generation: true,
            policy_carry: ryeos_node_runtime::node_policy::generation::PolicyCarryChoices {
                keep: Default::default(),
                reset: reset.iter().map(|section| (*section).to_owned()).collect(),
            },
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        }
    }

    /// An operator-applied native_capacity body that differs from the
    /// profile's: one more step of rollover work margin.
    fn operator_capacity_body(issued: &serde_json::Value) -> serde_json::Value {
        let mut body = issued.clone();
        let margin = body["incarnation"]["rollover_work_margin_steps"]
            .as_u64()
            .expect("rollover work margin");
        body["incarnation"]["rollover_work_margin_steps"] = (margin + 1).into();
        body
    }

    #[test]
    fn a_replacement_amends_the_capacity_issuance_only_when_native_capacity_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial generation");
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        let issued = installed_native_capacity(&state);
        let operator_body = operator_capacity_body(&issued);
        operator_applies_native_capacity(&state, &lock, operator_body.clone());
        assert_eq!(
            bound_capacity_policy(&state),
            as_capacity_policy(&operator_body)
        );
        let amendments = || {
            crate::native_capacity::read_capacity_policy_amendments(&state.join(".ryeos/state"))
                .expect("amendment evidence")
                .len()
        };
        assert_eq!(amendments(), 1);

        // Carried: the replacement keeps the operator's body, which is the
        // issuance in force, so nothing is amended.
        let carried = run_init_under_lock(
            &capacity_replacement(&state, &[]),
            &lock,
            None,
            InitAuthority::OperatorProcess,
        )
        .expect("carried replacement");
        assert!(carried.capacity_amendment.is_none());
        assert_eq!(
            bound_capacity_policy(&state),
            as_capacity_policy(&operator_body)
        );
        assert_eq!(amendments(), 1);

        // Reset: the profile's body differs from the issuance in force, so
        // the same replacement amends the issuance and seals a completion
        // that binds it.
        // The reset is applied the way the daemon applies it: no operator key,
        // the node key signing under the operator's request.
        let node = ryeos_node_runtime::identity::NodeIdentity::load(
            &state.join(".ryeos/node/identity/private_key.pem"),
        )
        .unwrap();
        let operator = lillux::crypto::load_signing_key(
            &ryeos_engine::roots::RuntimeRoot::new(state.clone()).operator_signing_key_path(),
        )
        .unwrap();
        let request = operator_request(&node, &operator, "node.reset.policy-generation");
        let reset = run_init_under_lock(
            &capacity_replacement(&state, &["native_capacity"]),
            &lock,
            None,
            InitAuthority::Request(crate::apply_authority::DocumentSigner::Request {
                node: node.signing_key(),
                request: &request,
            }),
        )
        .expect("a reset replacement amends and completes");
        // The amendment and the completion the node wrote are node-signed
        // and carry the request's digest; both verify through it.
        let request_digest = request.digest().unwrap();
        let amendment_document = fs::read_dir(state.join(".ryeos/config/onboarding"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("native-capacity-reanchor.")
            })
            .map(|entry| fs::read(entry.path()).unwrap())
            .map(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).unwrap())
            .find(|document| {
                document["body"]["authority"]["request_digest"] == request_digest.as_str()
            })
            .expect("the amendment the request authorized");
        assert_eq!(
            amendment_document["body"]["authority"]["signed_by"],
            "node_under_request"
        );
        let completion_document: serde_json::Value =
            serde_json::from_slice(&fs::read(init_completion_path(&state)).unwrap()).unwrap();
        assert_eq!(
            completion_document["body"]["authority"]["request_digest"],
            request_digest.as_str()
        );
        verify_init_completion(&state)
            .expect("the node-signed completion verifies through the operator's request")
            .expect("completion present");
        // The same completion with a request the operator did not sign is
        // refused, and the original verifies again once restored.
        let path = init_completion_path(&state);
        let original = fs::read(&path).unwrap();
        let stranger = Ed25519SigningKey::from_seed(&[42; 32]);
        let forged = operator_request(&node, &stranger, "node.reset.policy-generation");
        let mut tampered: serde_json::Value = serde_json::from_slice(&original).unwrap();
        tampered["request"] = serde_json::to_value(&forged).unwrap();
        tampered["body"]["authority"]["request_digest"] = forged.digest().unwrap().into();
        // The body changed, so the node signature no longer covers it.
        fs::write(&path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
        let refused = format!("{:#}", verify_init_completion(&state).unwrap_err());
        // The request's signer is judged first: a key that holds no grant here
        // verifies nothing, whatever the node's seal says.
        assert!(
            refused.contains("completion_root_signer_unrecorded"),
            "{refused}"
        );
        // Re-signed by the node over the forged digest: the seal holds, and the
        // request's own signer is still what is refused.
        let node_key = ryeos_node_runtime::identity::NodeIdentity::load(
            &state.join(".ryeos/node/identity/private_key.pem"),
        )
        .unwrap();
        let canonical = lillux::canonical_json(&tampered["body"]).unwrap();
        tampered["signature"] = crate::offline_operation::contract::encode_signature(
            &node_key.signing_key().sign(canonical.as_bytes()),
        )
        .into();
        fs::write(&path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
        let refused = format!("{:#}", verify_init_completion(&state).unwrap_err());
        assert!(
            refused.contains("completion_root_signer_unrecorded"),
            "{refused}"
        );
        fs::write(&path, &original).unwrap();
        verify_init_completion(&state).unwrap().unwrap();
        let amendment = reset
            .capacity_amendment
            .expect("the reset amends the issuance");
        assert!(!amendment.already_applied);
        assert_eq!(
            as_capacity_policy(&installed_native_capacity(&state)),
            as_capacity_policy(&issued)
        );
        assert_eq!(bound_capacity_policy(&state), as_capacity_policy(&issued));
        assert_eq!(amendments(), 2);

        // An interrupted replacement reruns to the same state: the amendment
        // is already in force and owes no second evidence line.
        invalidate_init_completion(&state).unwrap();
        let rerun = run_init_under_lock(
            &capacity_replacement(&state, &["native_capacity"]),
            &lock,
            None,
            InitAuthority::OperatorProcess,
        )
        .expect("rerun converges");
        assert!(
            rerun
                .capacity_amendment
                .expect("the rerun settles the amendment")
                .already_applied
        );
        assert_eq!(bound_capacity_policy(&state), as_capacity_policy(&issued));
        assert_eq!(amendments(), 2);
    }

    #[test]
    fn a_replacement_capacity_change_the_account_refuses_changes_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial generation");
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        let issued = installed_native_capacity(&state);
        let operator_body = operator_capacity_body(&issued);
        operator_applies_native_capacity(&state, &lock, operator_body.clone());
        let before = verify_init_completion(&state).unwrap().unwrap();

        // The amendment's own checks refuse (here its evidence log is
        // group-writable), so the replacement refuses before the completion
        // record is removed or any generation is published.
        let log = state
            .join(".ryeos/state")
            .join(crate::native_capacity::POLICY_AMENDMENT_EVIDENCE_LOG);
        fs::set_permissions(&log, fs::Permissions::from_mode(0o660)).unwrap();
        let error = run_init_under_lock(
            &capacity_replacement(&state, &["native_capacity"]),
            &lock,
            None,
            InitAuthority::OperatorProcess,
        )
        .expect_err("the account refuses the amendment");
        let rendered = format!("{error:#}");
        assert!(rendered.contains("refused before any change"), "{rendered}");
        assert!(rendered.contains("capacity reissue"), "{rendered}");
        let after = verify_init_completion(&state)
            .expect("the completion still verifies")
            .expect("the completion record is still present");
        assert_eq!(
            after.policy_generation_digest,
            before.policy_generation_digest
        );
        assert_eq!(
            bound_capacity_policy(&state),
            as_capacity_policy(&operator_body)
        );
        assert_eq!(
            as_capacity_policy(&installed_native_capacity(&state)),
            as_capacity_policy(&operator_body)
        );

        // With the account fit again, the same replacement completes.
        fs::set_permissions(&log, fs::Permissions::from_mode(0o600)).unwrap();
        run_init_under_lock(
            &capacity_replacement(&state, &["native_capacity"]),
            &lock,
            None,
            InitAuthority::OperatorProcess,
        )
        .expect("the replacement completes once the account admits it");
        assert_eq!(bound_capacity_policy(&state), as_capacity_policy(&issued));
    }

    /// A node whose operator applied a capacity body the profile does not
    /// carry, so a reset replacement amends the issuance, with an
    /// incarnation debit left outstanding by `process`, as a start that
    /// never released (a host that kills the daemon) leaves it.
    fn node_owing_a_debit(
        state: &Path,
        lock: &ryeos_node_runtime::state_lock::StateLock,
        process: &lillux::process_control::ExactProcessIdentity,
    ) -> serde_json::Value {
        let issued = installed_native_capacity(state);
        let operator_body = operator_capacity_body(&issued);
        operator_applies_native_capacity(state, lock, operator_body.clone());
        let in_force = crate::native_capacity::load_existing_capacity_binding(
            state,
            &ryeos_node_runtime::identity::node_identity_fingerprint(state).unwrap(),
            &as_capacity_policy(&operator_body),
        )
        .expect("the binding in force");
        crate::native_capacity::leave_outstanding_debit(state, &in_force, process, lock).unwrap();
        issued
    }

    // ---- Foreign-namespace predecessors at the real native-capacity startup.
    //
    // A foreign-namespace identity is a real identity of this process with
    // `pid_namespace` rewritten to another inode. That is the adversarial
    // case for the rule: its pid, birth ticks, boot and group all match a LIVE
    // process here, so any decision from the numbers would call it live; only
    // the namespace says the numbers are not comparable. The recorded
    // incarnation of a previous container is the same shape with other numbers.

    const HOLD_LOCK_ENV: &str = "RYEOS_TEST_HOLD_STATE_LOCK";

    /// Not a test when run normally. The parent tests re-execute this binary
    /// with `HOLD_LOCK_ENV` set, which makes this the second process: it takes
    /// the state lock, announces it on stdout and holds it until its stdin
    /// closes.
    #[test]
    fn hold_state_lock_helper_process() {
        use std::io::{Read as _, Write as _};
        let Ok(path) = std::env::var(HOLD_LOCK_ENV) else {
            return;
        };
        // A helper that outlives its parent exits by itself.
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(240));
            eprintln!("state-lock helper process: 240 s cap reached; exiting");
            std::process::exit(3);
        });
        // The parent released its own handle on this lock just before
        // spawning us, but a registered descriptor's close is deferred while
        // any other test thread has a process-creation window open, so the
        // kernel may still see it held for a moment. Wait it out boundedly.
        let _lock = ryeos_node_runtime::state_lock::StateLock::acquire_with_timeout(
            std::path::Path::new(&path),
            std::time::Duration::from_secs(120),
        )
        .expect("helper takes the state lock");
        println!("STATE_LOCK_HELD");
        std::io::stdout().flush().unwrap();
        let mut sink = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut sink);
    }

    /// A real second process holding the node's state lock. Dropping it closes
    /// its stdin, which ends the helper and releases the lock.
    struct OtherProcessHoldsStateLock {
        child: std::process::Child,
    }

    impl OtherProcessHoldsStateLock {
        fn start(lock_path: &Path) -> Self {
            use std::io::BufRead as _;
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "init::tests::hold_state_lock_helper_process",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(HOLD_LOCK_ENV, lock_path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            // Readiness is the helper's own announcement, read on a thread.
            // There is no wall-clock deadline here: a loaded runner can take
            // minutes just to start a second copy of this test binary, and
            // that delay says nothing about the lock. The wait ends when the
            // helper announces, or when its stdout closes (it exited or hit
            // its own cap), and the test's watchdog bounds the whole test.
            // libtest prints `test <name> ... ` without a newline before the
            // helper announces itself on the same line.
            let stdout = child.stdout.take().unwrap();
            let (ready, announced) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                for line in std::io::BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if line.contains("STATE_LOCK_HELD") {
                        let _ = ready.send(());
                        return;
                    }
                }
            });
            if announced.recv().is_err() {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the helper process exited without taking the state lock");
            }
            Self { child }
        }
    }

    impl Drop for OtherProcessHoldsStateLock {
        fn drop(&mut self) {
            // Closing stdin would end it, but another process can hold the
            // pipe's write end open; killing releases the lock regardless.
            drop(self.child.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Aborts the whole test process, naming the test, if it is still running
    /// after `seconds`: a hang becomes a named failure, not a job timeout.
    struct Watchdog(std::sync::Arc<std::sync::atomic::AtomicBool>);

    fn watchdog(test: &'static str, seconds: u64) -> Watchdog {
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = std::sync::Arc::clone(&finished);
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
            while std::time::Instant::now() < deadline {
                if seen.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            eprintln!("WATCHDOG: test `{test}` still running after {seconds} s; aborting");
            std::process::abort();
        });
        Watchdog(finished)
    }

    impl Drop for Watchdog {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn foreign_namespace_identity() -> lillux::process_control::ExactProcessIdentity {
        let mut foreign = lillux::process_control::capture_current_process_identity().unwrap();
        let other = if foreign.pid_namespace == "pid:[1]" {
            "pid:[2]"
        } else {
            "pid:[1]"
        };
        foreign.pid_namespace = other.to_owned();
        // Matching boot, pid and birth, yet neither alive nor ended.
        assert!(matches!(
            foreign.observe_end(),
            Err(lillux::ProcessEndError::ForeignPidNamespace { .. })
        ));
        foreign
    }

    fn ended_process_identity() -> lillux::process_control::ExactProcessIdentity {
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg("read x")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let dead =
            lillux::process_control::capture_exact_process_identity(child.id(), None).unwrap();
        drop(child.stdin.take());
        child.wait().unwrap();
        assert!(dead.has_ended().unwrap());
        dead
    }

    /// With a second process holding the lock the node cannot even take it,
    /// so no start can obtain the witness and nothing is classified; once it
    /// is free the very same start proceeds.
    fn assert_startup_refused_while_held_and_proceeds_when_free(state: &Path) {
        use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};
        let lock_path = default_lock_path(state);
        let holder = OtherProcessHoldsStateLock::start(&lock_path);
        // A start under a held lock refuses promptly; it never waits it out.
        let started = std::time::Instant::now();
        assert!(
            StateLock::acquire_with_timeout(&lock_path, std::time::Duration::from_millis(300))
                .is_err(),
            "the state lock is held by another process"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "refusing a held lock took {:?}",
            started.elapsed()
        );
        assert!(
            StateLock::acquire(&lock_path).is_err(),
            "the state lock is still held by another process"
        );
        drop(holder);
        let lock = StateLock::acquire(&lock_path).expect("lock is free once the holder exits");
        // A lock that does not protect this app root is no proof either.
        let other_directory = tempfile::tempdir().unwrap();
        let other = StateLock::acquire(&other_directory.path().join("other.lock")).unwrap();
        let wrong = crate::native_capacity::startup_seams::open_and_debit(state, &other)
            .expect_err("a lock of another root must not admit this start");
        assert!(!format!("{wrong:#}").is_empty());
        crate::native_capacity::startup_seams::open_and_debit(state, &lock)
            .expect("under the state lock the foreign-namespace predecessor counts as ended");
    }

    /// Site: the outstanding debit of the previous incarnation
    /// (`prepare_open`, before redo; the check after redo re-classifies the
    /// same identity and is reached only after this one passed).
    #[test]
    fn foreign_namespace_debit_is_refused_while_another_process_holds_the_state_lock_and_settled_when_free()
     {
        let _watchdog = watchdog(
            "foreign_namespace_debit_is_refused_while_another_process_holds_the_state_lock_and_settled_when_free",
            300,
        );
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial generation");
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        node_owing_a_debit(&state, &lock, &foreign_namespace_identity());
        drop(lock);
        assert_startup_refused_while_held_and_proceeds_when_free(&state);
    }

    /// Site: the previous recovery process (`ensure_recovery_attempt`). The
    /// debit's own incarnation is plainly dead; the earlier start that
    /// charged a recovery attempt was in another pid namespace.
    #[test]
    fn foreign_namespace_recovery_process_is_refused_while_another_process_holds_the_state_lock_and_settled_when_free()
     {
        let _watchdog = watchdog(
            "foreign_namespace_recovery_process_is_refused_while_another_process_holds_the_state_lock_and_settled_when_free",
            300,
        );
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial generation");
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        node_owing_a_debit(&state, &lock, &ended_process_identity());
        crate::native_capacity::startup_seams::charge_recovery_for(
            &state,
            &lock,
            &foreign_namespace_identity(),
        )
        .expect("a crashed start's recovery charge");
        drop(lock);
        assert_startup_refused_while_held_and_proceeds_when_free(&state);
    }

    // ---- Pre-cut capacity records of a killed daemon.

    /// A node whose capacity files hold what a killed daemon of the previous
    /// schema left: an outstanding debit and a charged recovery attempt, both
    /// naming dead incarnations, stored with identities that lack
    /// `pid_namespace`. `mutate` may damage the stored identity further.
    fn node_with_pre_cut_capacity_records(
        state: &Path,
        user: &Path,
        mutate: &dyn Fn(String) -> String,
    ) -> (
        ryeos_node_runtime::state_lock::StateLock,
        crate::native_capacity::CapacityAccountSummary,
    ) {
        run_init(&make_opts(state, user)).expect("initial generation");
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(state),
        )
        .unwrap();
        node_owing_a_debit(state, &lock, &ended_process_identity());
        crate::native_capacity::startup_seams::charge_recovery_for(
            state,
            &lock,
            &ended_process_identity(),
        )
        .expect("a killed start's recovery charge");
        let summary = crate::native_capacity::inspect_capacity_account(state)
            .unwrap()
            .expect("capacity account");
        assert!(summary.outstanding_incarnation && summary.recovery_attempts_used == 1);
        crate::native_capacity::downgrade_to_pre_cut_for_test(state, mutate).unwrap();
        (lock, summary)
    }

    /// The documented cut, run as the offline operation runs it, retires the
    /// pre-cut records and the node then starts, settles the dead incarnation
    /// and debits normally.
    #[test]
    fn the_execution_history_cut_re_records_pre_cut_capacity_records_and_the_node_starts() {
        let _watchdog = watchdog(
            "the_execution_history_cut_re_records_pre_cut_capacity_records_and_the_node_starts",
            300,
        );
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let (lock, before) = node_with_pre_cut_capacity_records(&state, &user, &|json| json);
        // The pre-cut files do not decode, and the refusal names the cure.
        let refused = crate::native_capacity::startup_seams::open_and_debit(&state, &lock)
            .expect_err("a pre-cut record cannot start");
        let refused = format!("{refused:#}");
        assert!(
            refused.contains("predates recorded pid namespaces")
                && refused.contains("ryeos node reset execution-history --confirm"),
            "{refused}"
        );
        assert!(crate::native_capacity::inspect_capacity_account(&state).is_err());

        // A node that has run has a State store and a Runtime store; a freshly
        // initialised one has neither, so establish them the way a first live
        // boot does. The reset issues its own native host, hence the serial.
        let config =
            ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
                app_root: Some(state.clone()),
                ..Default::default()
            })
            .unwrap();
        ryeos_app::runtime_db::test_native::seed_node(&config, true);
        let _serial = lillux_sqlite::test_host::serial();
        let epoch = ryeos_app::runtime_db::RuntimeDb::current_operator_schema_epoch();
        let report = crate::offline_operation::handlers::reset_execution_history_for_test(
            &state,
            &lock,
            epoch - 1,
            epoch,
        )
        .expect("the documented cut");
        assert_eq!(
            report["native_capacity_cut"],
            serde_json::json!({"anchor_rewritten": true, "account_rewritten": true})
        );
        // Idempotent: a rerun finds nothing left to re-record.
        let again = crate::offline_operation::handlers::reset_execution_history_for_test(
            &state,
            &lock,
            epoch - 1,
            epoch,
        )
        .expect("the cut reruns");
        assert_eq!(
            again["native_capacity_cut"],
            serde_json::json!({"anchor_rewritten": false, "account_rewritten": false})
        );

        crate::native_capacity::startup_seams::open_and_debit(&state, &lock)
            .expect("the node starts, settles the dead incarnation and debits");
        let after = crate::native_capacity::inspect_capacity_account(&state)
            .unwrap()
            .expect("capacity account");
        // Same epoch; the settlement spent one more recovery attempt and
        // refunded nothing; the new incarnation took the next sequence.
        assert_eq!(after.epoch, before.epoch);
        assert_eq!(after.sequence, before.sequence + 1);
        assert_eq!(
            after.recovery_attempts_used,
            before.recovery_attempts_used + 1
        );
        assert!(after.outstanding_incarnation);
        assert!(after.incarnations_remaining <= before.incarnations_remaining);
    }

    /// A cut that dies between its two writes leaves the anchor re-recorded and
    /// the account not yet: a start refuses it naming the cure rather than as
    /// corruption, and rerunning the cut lets the node start.
    #[test]
    fn a_cut_interrupted_between_its_writes_refuses_a_start_with_the_cure_and_the_rerun_starts_the_node()
     {
        let _watchdog = watchdog(
            "a_cut_interrupted_between_its_writes_refuses_a_start_with_the_cure_and_the_rerun_starts_the_node",
            300,
        );
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let (lock, _) = node_with_pre_cut_capacity_records(&state, &user, &|json| json);
        let interrupted =
            crate::native_capacity::retire_with_fault_for_test(&state, &lock, &mut |step| {
                if step == crate::native_capacity::CutStep::AnchorReplaced {
                    anyhow::bail!("injected interruption");
                }
                Ok(())
            })
            .expect_err("the cut is interrupted");
        assert!(format!("{interrupted:#}").contains("injected interruption"));
        let refused = crate::native_capacity::startup_seams::open_and_debit(&state, &lock)
            .expect_err("a half-cut account cannot start");
        let refused = format!("{refused:#}");
        assert!(
            refused.contains("predates recorded pid namespaces")
                && refused.contains("ryeos node reset execution-history --confirm"),
            "{refused}"
        );
        let rerun = crate::native_capacity::retire_pre_cut_identity_records(&state, &lock)
            .expect("the cut reruns");
        assert!(!rerun.anchor_rewritten && rerun.account_rewritten);
        crate::native_capacity::startup_seams::open_and_debit(&state, &lock)
            .expect("the node starts once the cut has finished");
    }

    /// The step keys on the exact pre-cut shape: a record that fails to
    /// decode for any other reason is refused and left as it was.
    #[test]
    fn the_cut_refuses_a_capacity_record_that_is_not_the_pre_cut_shape() {
        let _watchdog = watchdog(
            "the_cut_refuses_a_capacity_record_that_is_not_the_pre_cut_shape",
            300,
        );
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        // An identity of the old shape that is also damaged: a renamed key.
        let (lock, _) = node_with_pre_cut_capacity_records(&state, &user, &|json| {
            json.replace("\"target_pid\"", "\"target_pidx\"")
        });
        let files = |name: &str| {
            std::fs::read(state.join(".ryeos/node/native-capacity").join(name)).unwrap()
        };
        let (account, anchor) = (files("account"), files("anchor"));
        let epoch = ryeos_app::runtime_db::RuntimeDb::current_operator_schema_epoch();
        let error = crate::offline_operation::handlers::reset_execution_history_for_test(
            &state,
            &lock,
            epoch - 1,
            epoch,
        )
        .expect_err("a damaged record is not the pre-cut shape");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("not the pre-cut shape") || rendered.contains("pre-cut"),
            "{rendered}"
        );
        assert_eq!((files("account"), files("anchor")), (account, anchor));
    }

    #[test]
    fn a_replacement_over_a_live_incarnation_debit_changes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial generation");
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        let live = lillux::process_control::capture_current_process_identity().unwrap();
        node_owing_a_debit(&state, &lock, &live);
        let before = verify_init_completion(&state).unwrap().unwrap();

        let error = run_init_under_lock(
            &capacity_replacement(&state, &["native_capacity"]),
            &lock,
            None,
            InitAuthority::OperatorProcess,
        )
        .expect_err("a live incarnation's debit refuses the amendment");
        let rendered = format!("{error:#}");
        assert!(rendered.contains("refused before any change"), "{rendered}");
        assert!(rendered.contains("remains live or unproved"), "{rendered}");
        let after = verify_init_completion(&state).unwrap().unwrap();
        assert_eq!(
            after.policy_generation_digest,
            before.policy_generation_digest
        );
    }

    #[test]
    fn a_replacement_settles_a_dead_incarnation_before_amending() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial generation");
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        // A process this test owned and reaped: its death is the kernel's.
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg("read x")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let dead =
            lillux::process_control::capture_exact_process_identity(child.id(), None).unwrap();
        drop(child.stdin.take());
        child.wait().unwrap();
        assert!(dead.has_ended().unwrap());
        let issued = node_owing_a_debit(&state, &lock, &dead);

        let report = run_init_under_lock(
            &capacity_replacement(&state, &["native_capacity"]),
            &lock,
            None,
            InitAuthority::OperatorProcess,
        )
        .expect("the replacement settles the dead incarnation and amends");
        let amendment = report.capacity_amendment.expect("the amendment");
        assert!(!amendment.already_applied);
        assert_eq!(
            amendment.settled_incarnation.as_deref(),
            Some(dead.incarnation_digest().unwrap().as_str())
        );
        assert_eq!(bound_capacity_policy(&state), as_capacity_policy(&issued));

        invalidate_init_completion(&state).unwrap();
        let rerun = run_init_under_lock(
            &capacity_replacement(&state, &["native_capacity"]),
            &lock,
            None,
            InitAuthority::OperatorProcess,
        )
        .expect("rerun converges");
        let again = rerun.capacity_amendment.expect("the rerun names it");
        assert!(again.already_applied);
        assert_eq!(again.settled_incarnation, None);
    }

    #[test]
    fn explicit_policy_cut_reconciles_the_profiles_exact_bundle_inventory() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial standard generation");
        let node_key = fs::read(state.join(".ryeos/node/identity/private_key.pem")).unwrap();
        let operator_key =
            fs::read(state.join(".ryeos/node/operator/signing/private_key.pem")).unwrap();
        fs::write(state.join(".ryeos/state/preserved-sentinel"), b"preserved").unwrap();

        let replacement = InitOptions {
            app_root: state.clone(),
            bind: None,
            uds_path: None,
            source_dir: workspace_root().join("bundles"),
            trust_files: vec![dev_trust_file()],
            node_profile: Some("standard-central-auth".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: None,
            replace_node_policy_generation: true,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        };
        run_init(&replacement).expect("replace policy and exact bundle inventory");

        let trust = TrustStore::load_node_registry(&state).unwrap();
        let profile = load_trusted_init_node_profile(
            &workspace_root().join("bundles"),
            "standard-central-auth",
            &trust,
        )
        .unwrap();
        assert_eq!(
            installed_bundle_names(&state).unwrap(),
            profile.exact_bundles().iter().cloned().collect()
        );
        assert_eq!(
            fs::read(state.join(".ryeos/node/identity/private_key.pem")).unwrap(),
            node_key
        );
        assert_eq!(
            fs::read(state.join(".ryeos/node/operator/signing/private_key.pem")).unwrap(),
            operator_key
        );
        assert_eq!(
            fs::read(state.join(".ryeos/state/preserved-sentinel")).unwrap(),
            b"preserved"
        );
    }

    #[test]
    fn a_host_class_needing_a_host_service_is_refused_without_an_adapter() {
        use lillux::host_floor::InitSystem;
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        run_init(&make_opts(&state, &user)).expect("initial current generation");
        let trust = TrustStore::load_node_registry(&state).unwrap();
        let profile =
            load_trusted_init_node_profile(&workspace_root().join("bundles"), "standard", &trust)
                .unwrap();
        for (class, init, admitted) in [
            ("local", InitSystem::Runit, true),
            ("local", InitSystem::Systemd, true),
            ("local", InitSystem::None, false),
            ("hosted", InitSystem::Systemd, true),
            ("hosted", InitSystem::None, true),
        ] {
            let selected = select_profile_host_class("standard", &profile, Some(class)).unwrap();
            let result = require_host_service_adapter("standard", &selected, init);
            assert_eq!(result.is_ok(), admitted, "{class} on {}", init.name());
            if let Err(error) = result {
                assert!(
                    format!("{error:#}").contains("host_service_init_unsupported"),
                    "{error:#}"
                );
            }
        }
    }

    #[test]
    fn explicit_policy_cut_records_each_selected_node_profile_in_the_substrate_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = InitOptions {
            node_profile: Some("core".to_owned()),
            ..make_opts(&state, &tmp.path().join("home"))
        };
        opts.substrate_identity = Some(
            SubstrateIdentity::new(
                format!("sha256:{}", "1".repeat(64)),
                1,
                Some("core".to_owned()),
                Some("local".to_owned()),
            )
            .unwrap(),
        );
        run_init(&opts).expect("initial core generation");
        let recorded = |state: &Path| {
            load_substrate_identity_record(state).expect("recorded substrate identity")
        };
        let initial = recorded(&state);
        assert_eq!(initial.node_profile.as_deref(), Some("core"));

        for profile in ["core-scheduling", "core"] {
            opts.node_profile = Some(profile.to_owned());
            opts.substrate_identity = None;
            opts.replace_node_policy_generation = true;
            run_init(&opts).unwrap_or_else(|error| panic!("replace with {profile}: {error:#}"));
            let identity = recorded(&state);
            assert_eq!(identity.node_profile.as_deref(), Some(profile));
            assert_eq!(identity.host_class, initial.host_class);
            assert_eq!(identity.image_digest, initial.image_digest);
        }

        opts.host_class = Some("other".to_owned());
        let refused = run_init(&opts).expect_err("a host-class change is refused");
        assert!(
            format!("{refused:#}").contains("disagrees with the class"),
            "got: {refused:#}"
        );
    }

    fn offered_substrate_identity(
        digest_nibble: &str,
        protocol: u32,
        host_class: &str,
    ) -> SubstrateIdentity {
        SubstrateIdentity::new(
            format!("sha256:{}", digest_nibble.repeat(64)),
            protocol,
            Some("standard".to_owned()),
            Some(host_class.to_owned()),
        )
        .unwrap()
    }

    #[test]
    fn a_substrate_image_move_is_refused_without_the_confirmed_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let before = fs::read(substrate_identity_path(&state)).unwrap();

        opts.replace_node_policy_generation = true;
        opts.substrate_identity = Some(offered_substrate_identity("2", 1, "local"));
        let error = run_init(&opts).expect_err("an image move needs the flags");
        let message = format!("{error:#}");
        assert!(message.contains(&"1".repeat(64)), "{message}");
        assert!(message.contains(&"2".repeat(64)), "{message}");
        assert!(
            message.contains("--replace-substrate-identity")
                && message.contains("--confirm-substrate-identity-replacement"),
            "{message}"
        );
        assert_eq!(fs::read(substrate_identity_path(&state)).unwrap(), before);
    }

    #[test]
    fn init_records_the_profiles_offline_limits_and_every_reseal_carries_them() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let profile_limits = authored_profile("standard")
            .offline_limits
            .expect("the shipped profile names offline limits");
        let recorded = |state: &Path| {
            verify_init_completion(state)
                .unwrap()
                .unwrap()
                .offline_limits
        };
        assert_eq!(recorded(&state), Some(profile_limits));

        // A reseal that changes nothing about the limits keeps them.
        let node_key = load_node_signing_key(&state).unwrap();
        seal_current_init_completion(
            &state,
            None,
            crate::apply_authority::DocumentSigner::Node(&node_key),
            None,
        )
        .unwrap();
        assert_eq!(recorded(&state), Some(profile_limits));

        // The one change path moves them, and a later reseal carries the new
        // values, not the profile's.
        let changed = ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 3,
            max_request_lifetime_secs: 7200,
            default_request_lifetime_secs: 600,
        };
        seal_current_init_completion_with_limits(
            &state,
            None,
            crate::apply_authority::DocumentSigner::Node(&node_key),
            None,
            Some(changed),
        )
        .unwrap();
        assert_eq!(recorded(&state), Some(changed));
        seal_current_init_completion(
            &state,
            None,
            crate::apply_authority::DocumentSigner::Node(&node_key),
            None,
        )
        .unwrap();
        assert_eq!(recorded(&state), Some(changed));
    }

    #[test]
    fn the_limits_reader_proves_the_record_and_nothing_about_live_state() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(sealed_offline_limits(tmp.path()).unwrap(), None);
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let recorded = sealed_offline_limits(&state).unwrap();
        assert!(recorded.is_some());

        // The policy generation no longer matches the record, so the full
        // verification refuses; the limits are still read.
        let generation = ryeos_node_runtime::node_policy::generation::policy_directory(&state);
        fs::remove_dir_all(&generation).unwrap();
        assert!(verify_init_completion(&state).is_err());
        assert_eq!(sealed_offline_limits(&state).unwrap(), recorded);

        // A record whose limits were edited no longer verifies, so the limits
        // are refused, never read.
        let path = init_completion_path(&state);
        let text = fs::read_to_string(&path).unwrap();
        let edited = text.replace("\"max_inbox_requests\": 16", "\"max_inbox_requests\": 900");
        assert_ne!(text, edited);
        fs::write(&path, edited).unwrap();
        assert!(sealed_offline_limits(&state).is_err());
    }

    /// A request for `operation` signed by the node's own operator and
    /// delivered the way the operator socket delivers it.
    fn deliver_as_operator(
        state: &Path,
        operation: &str,
        arguments: serde_json::Value,
        expected_result: BTreeMap<String, String>,
        lifetime_secs: i64,
    ) -> Result<
        crate::offline_operation::deliver::Accepted,
        crate::offline_operation::deliver::DeliveryError,
    > {
        let operator = lillux::crypto::load_signing_key(
            &ryeos_engine::roots::RuntimeRoot::new(state.to_path_buf()).operator_signing_key_path(),
        )
        .unwrap();
        deliver_signed_by(
            state,
            &operator,
            operation,
            arguments,
            expected_result,
            lifetime_secs,
        )
    }

    /// [`deliver_as_operator`] signed by `operator`.
    fn deliver_signed_by(
        state: &Path,
        operator: &Ed25519SigningKey,
        operation: &str,
        arguments: serde_json::Value,
        expected_result: BTreeMap<String, String>,
        lifetime_secs: i64,
    ) -> Result<
        crate::offline_operation::deliver::Accepted,
        crate::offline_operation::deliver::DeliveryError,
    > {
        use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody, SignedRequest};
        let node = ryeos_node_runtime::identity::NodeIdentity::load(
            &state
                .join(ryeos_engine::AI_DIR)
                .join("node/identity/private_key.pem"),
        )
        .unwrap();
        let facts = crate::offline_operation::read_facts(state).unwrap();
        let spec = crate::offline_operation::table::lookup(operation).unwrap();
        let now = lillux::time::unix_secs_now();
        // Every request names the grant its signer holds.
        let grant_digest = std::fs::read(
            crate::offline_operation::authorized_keys_dir(state).join(format!(
                "{}.toml",
                compute_fingerprint(&operator.public_key())
            )),
        )
        .ok()
        .map(|bytes| lillux::sha256_hex(&bytes));
        let body = RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: node.fingerprint().to_owned(),
            signer_fingerprint: compute_fingerprint(&operator.public_key()),
            signer_grant_digest: grant_digest,
            signer_origin_site_id: None,
            operation: operation.to_owned(),
            arguments,
            inputs: BTreeMap::new(),
            expected_result,
            precondition: crate::offline_operation::facts::MANDATORY_FACTS
                .iter()
                .chain(spec.preconditions)
                .map(|fact| ((*fact).to_owned(), facts[*fact].clone()))
                .collect(),
            issued_at: lillux::time::iso8601_from_unix_secs(now - 30),
            not_after: lillux::time::iso8601_from_unix_secs(
                now.checked_add_signed(lifetime_secs).unwrap(),
            ),
        };
        let request = SignedRequest::sign(body, operator).unwrap();
        crate::offline_operation::deliver::accept(
            state,
            &node,
            &compute_fingerprint(&operator.public_key()),
            &request,
            &BTreeMap::new(),
            now,
            true,
        )
    }

    /// The operator's key on a freshly initialised node and what it asks to
    /// pass on, judged the offline way.
    fn offline_pass_on(
        state: &Path,
        names: &[&str],
    ) -> Result<
        Vec<ryeos_node_runtime::condition::Condition>,
        ryeos_node_runtime::offline_admission::OfflineRefusal,
    > {
        let operator = lillux::crypto::load_signing_key(
            &ryeos_engine::roots::RuntimeRoot::new(state.to_path_buf()).operator_signing_key_path(),
        )
        .unwrap();
        let node = ryeos_node_runtime::identity::NodeIdentity::load(
            &state
                .join(ryeos_engine::AI_DIR)
                .join("node/identity/private_key.pem"),
        )
        .unwrap();
        ryeos_node_runtime::offline_admission::offline_pass_on_conditions(
            state,
            &ryeos_engine::roots::RuntimeRoot::new(state.to_path_buf()).authorized_keys_dir(),
            &node,
            lillux::time::unix_secs_now(),
            &compute_fingerprint(&operator.public_key()),
            &names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn an_offline_signer_passes_on_what_its_role_gives_and_no_more() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        // The operator holds its grantable names only through the full role.
        let carried = offline_pass_on(&state, &["ryeos.execute.service.objects/get"])
            .expect("a name the role gives is passed on");
        // The role's custody rule rides on what is passed on.
        assert!(
            carried.iter().any(|condition| matches!(
                condition,
                ryeos_node_runtime::condition::Condition::Custody { .. }
            )),
            "{carried:?}"
        );
    }

    #[test]
    fn an_offline_signer_whose_role_cannot_be_read_holds_nothing_through_it() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(&state).unwrap();
        let registrations = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
            app_root: &state,
            trust_store: &trust,
        }
        .load_registrations()
        .unwrap();
        let core = registrations
            .iter()
            .find(|record| record.name == "core")
            .expect("the core bundle is registered");
        // The role item no longer verifies: its bytes changed after signing.
        let role = core.path.join(".ryeos/node/roles/full.yaml");
        let mut text = fs::read_to_string(&role).unwrap();
        text.push_str("# tampered\n");
        fs::write(&role, text).unwrap();
        let refused = offline_pass_on(&state, &["ryeos.execute.service.objects/get"]);
        let Err(ryeos_node_runtime::offline_admission::OfflineRefusal::Refused { code, detail }) =
            refused
        else {
            panic!("a name held only through an unreadable role is refused: {refused:?}");
        };
        assert_eq!(code, "issuer_not_holding");
        assert!(detail.contains("role_refusal"), "{detail}");
    }

    #[test]
    fn an_operator_rotation_keeps_the_recorded_offline_limits() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let node_key = load_node_signing_key(&state).unwrap();
        let recorded = ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 5,
            max_request_lifetime_secs: 600,
            default_request_lifetime_secs: 300,
        };
        seal_current_init_completion_with_limits(
            &state,
            None,
            crate::apply_authority::DocumentSigner::Node(&node_key),
            None,
            Some(recorded),
        )
        .unwrap();

        let prepared = crate::key_rotation::prepare_rotation_stating(
            &state,
            crate::key_rotation::RotatedKey::Operator,
            Some(ryeos_engine::trust::KeyCustody::File),
        )
        .unwrap();
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        crate::key_rotation::rotate(
            crate::key_rotation::RotatedKey::Operator,
            crate::key_rotation::RotationRequest {
                app_root: &state,
                state_lock: &lock,
                node_key: &node_key,
                request_digest: &"1".repeat(64),
                signer_fingerprint: &prepared.old_fingerprint,
                signer: crate::apply_authority::DocumentSigner::Node(&node_key),
                statement: std::str::from_utf8(&prepared.statement).unwrap(),
                genesis: prepared.genesis.as_deref(),
            },
        )
        .expect("the rotation completes");
        drop(lock);

        // The record the node now reads is the one it had, under the new
        // operator, and a request signed by the new operator is judged by it.
        assert_eq!(sealed_offline_limits(&state).unwrap(), Some(recorded));
        let new_operator = lillux::crypto::load_signing_key(
            &crate::key_rotation::RotatedKey::Operator
                .staged_dir(&ryeos_engine::roots::RuntimeRoot::new(state.clone()))
                .join("next")
                .join("private_key.pem"),
        )
        .unwrap();
        let too_long = deliver_signed_by(
            &state,
            &new_operator,
            "node.allow-restart",
            serde_json::json!({}),
            BTreeMap::new(),
            3600,
        );
        assert!(
            matches!(
                too_long,
                Err(crate::offline_operation::deliver::DeliveryError::Refused(ref refusal))
                    if refusal.reason == crate::offline_operation::contract::RefusalReason::InvalidLifetime
            ),
            "a request signed by the new operator is judged by the recorded limits"
        );
    }

    /// A completion the node seals under its operator's staged-apply, plan
    /// apply or replace request verifies at boot; one sealed under a request for an
    /// operation off the list is refused.
    #[test]
    fn boot_accepts_a_completion_sealed_under_a_bundle_apply_or_replace_request_only() {
        use crate::offline_operation::contract::SignedRequest;
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let node_key = load_node_signing_key(&state).unwrap();
        let root = ryeos_engine::roots::RuntimeRoot::new(state.clone());
        let operator = lillux::crypto::load_signing_key(
            &crate::key_rotation::RotatedKey::Operator.key_path(&root),
        )
        .unwrap();
        let operator_fingerprint = compute_fingerprint(&operator.public_key());
        let grant_digest = lillux::sha256_hex(
            &std::fs::read(
                crate::offline_operation::authorized_keys_dir(&state)
                    .join(format!("{operator_fingerprint}.toml")),
            )
            .unwrap(),
        );
        let seal_under = |operation: &str| {
            let mut body =
                crate::apply_authority::test_request(&node_key, &operator, operation).body;
            body.node_fingerprint = compute_fingerprint(&node_key.public_key());
            body.signer_grant_digest = Some(grant_digest.clone());
            let request = SignedRequest::sign(body, &operator).unwrap();
            seal_current_init_completion(
                &state,
                None,
                crate::apply_authority::DocumentSigner::Request {
                    node: &node_key,
                    request: &request,
                },
                None,
            )
            .unwrap();
        };
        for operation in [
            "node.bundle.apply-staged",
            "node.bundle.apply-staged-plan",
            "node.bundle.replace",
        ] {
            seal_under(operation);
            verify_init_completion(&state).unwrap_or_else(|error| {
                panic!("a completion sealed under {operation} does not verify: {error:#}")
            });
        }
        seal_under("node.bundle-set.update");
        let refused = verify_init_completion(&state)
            .expect_err("a completion sealed under an operation off the list verifies");
        assert!(
            format!("{refused:#}").contains("apply_authority_request_operation"),
            "{refused:#}"
        );
    }

    /// What the completion in force is when an operator rotation dies after
    /// the old grant moved and before the reseal.
    #[derive(Clone, Copy)]
    enum Latest {
        /// A root the operator's key signed.
        KeyRoot,
        /// A root sealed under a request the operator signed.
        RequestRoot,
    }

    /// Init, make the completion `latest`, run an operator rotation up to the
    /// grant move and stop, then show the node refuses typed, the rerun of the
    /// same request finishes, and the node verifies its completion.
    fn killed_rotation_is_finished_by_its_rerun(latest: Latest) {
        use crate::offline_operation::contract::SignedRequest;
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let node_key = load_node_signing_key(&state).unwrap();
        let root = ryeos_engine::roots::RuntimeRoot::new(state.clone());
        let operator = lillux::crypto::load_signing_key(
            &crate::key_rotation::RotatedKey::Operator.key_path(&root),
        )
        .unwrap();
        let operator_fingerprint = compute_fingerprint(&operator.public_key());
        let grant_digest = lillux::sha256_hex(
            &std::fs::read(
                crate::offline_operation::authorized_keys_dir(&state)
                    .join(format!("{operator_fingerprint}.toml")),
            )
            .unwrap(),
        );
        let request_by_operator = |operation: &str| {
            let mut body =
                crate::apply_authority::test_request(&node_key, &operator, operation).body;
            body.node_fingerprint = compute_fingerprint(&node_key.public_key());
            body.signer_grant_digest = Some(grant_digest.clone());
            // Judged against the completion in force, as every request is.
            body.precondition.insert(
                crate::offline_operation::facts::FACT_INIT_COMPLETION.to_owned(),
                lillux::sha256_hex(
                    &std::fs::read(crate::init::init_completion_path(&state))
                        .expect("the node has a completion"),
                ),
            );
            SignedRequest::sign(body, &operator).unwrap()
        };
        match latest {
            Latest::KeyRoot => {}
            Latest::RequestRoot => {
                let request = request_by_operator("node.limits.set");
                seal_current_init_completion(
                    &state,
                    None,
                    crate::apply_authority::DocumentSigner::Request {
                        node: &node_key,
                        request: &request,
                    },
                    None,
                )
                .unwrap();
            }
        }
        let prepared = crate::key_rotation::prepare_rotation_stating(
            &state,
            crate::key_rotation::RotatedKey::Operator,
            Some(ryeos_engine::trust::KeyCustody::File),
        )
        .unwrap();
        let request_digest = "2".repeat(64);
        let new_operator = lillux::crypto::load_signing_key(
            &crate::key_rotation::RotatedKey::Operator
                .staged_dir(&root)
                .join("next")
                .join("private_key.pem"),
        )
        .unwrap();
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        // The run reaches the grant move and stops there.
        crate::key_rotation::reissue_operator_grant(
            &state,
            &lock,
            &node_key,
            &new_operator.public_key(),
            &prepared.old_fingerprint,
            &request_digest,
            Some(ryeos_engine::trust::KeyCustody::File),
        )
        .unwrap();
        // Boot in that window refuses typed and names the rotation's rerun.
        let boot = verify_init_completion(&state)
            .expect_err("a node whose rotation did not finish refuses to boot");
        let text = format!("{boot:#}");
        assert!(text.contains("completion_root_signer_unrecorded"), "{text}");
        assert!(text.contains("operator rotate"), "{text}");
        // Another request's rotation is no stand-in for this one.
        let other = RotationSeal::carried(&state, &"3".repeat(64))
            .expect_err("a request that logged no rotation finds no signer for the old root");
        assert!(
            format!("{other:#}").contains("completion_root_signer_unrecorded"),
            "{other:#}"
        );
        crate::key_rotation::rotate(
            crate::key_rotation::RotatedKey::Operator,
            crate::key_rotation::RotationRequest {
                app_root: &state,
                state_lock: &lock,
                node_key: &node_key,
                request_digest: &request_digest,
                signer_fingerprint: &prepared.old_fingerprint,
                signer: crate::apply_authority::DocumentSigner::Node(&node_key),
                statement: std::str::from_utf8(&prepared.statement).unwrap(),
                genesis: prepared.genesis.as_deref(),
            },
        )
        .expect("the rerun finishes the rotation");
        drop(lock);
        verify_init_completion(&state)
            .expect("the node verifies its completion")
            .expect("a completion");
    }

    #[test]
    fn an_operator_rotation_killed_after_the_grant_moved_is_finished_by_a_rerun_over_a_key_root() {
        killed_rotation_is_finished_by_its_rerun(Latest::KeyRoot);
    }

    #[test]
    fn an_operator_rotation_killed_after_the_grant_moved_is_finished_by_a_rerun_over_a_request_root()
     {
        killed_rotation_is_finished_by_its_rerun(Latest::RequestRoot);
    }

    #[test]
    fn a_policy_update_keeps_the_limits_node_limits_set_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let node_key = load_node_signing_key(&state).unwrap();
        let recorded = ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 5,
            max_request_lifetime_secs: 600,
            default_request_lifetime_secs: 300,
        };
        seal_current_init_completion_with_limits(
            &state,
            None,
            crate::apply_authority::DocumentSigner::Node(&node_key),
            None,
            Some(recorded),
        )
        .unwrap();

        // The policy update's seal.
        let digest = verify_init_completion(&state)
            .unwrap()
            .unwrap()
            .policy_generation_digest;
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        seal_init_completion_after_policy_update(
            &state,
            &digest,
            &lock,
            crate::apply_authority::DocumentSigner::Node(&node_key),
        )
        .unwrap();
        drop(lock);
        assert_eq!(sealed_offline_limits(&state).unwrap(), Some(recorded));
    }

    #[test]
    fn a_profile_selecting_reset_replaces_sealed_limits_and_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = make_opts(&state, &tmp.path().join("home"));
        let first = run_init(&opts).expect("initial generation");
        assert_eq!(first.offline_limits_replacement, None);
        let profile = authored_profile("standard").offline_limits.unwrap();
        let node_key = load_node_signing_key(&state).unwrap();
        let changed = ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 3,
            max_request_lifetime_secs: 7200,
            default_request_lifetime_secs: 600,
        };
        seal_current_init_completion_with_limits(
            &state,
            None,
            crate::apply_authority::DocumentSigner::Node(&node_key),
            None,
            Some(changed),
        )
        .unwrap();
        // A policy generation reset names the profile: its limits win, said
        // aloud.
        opts.replace_node_policy_generation = true;
        let again = run_init(&opts).expect("a profile-selecting reset");
        assert_eq!(
            again.offline_limits_replacement,
            Some(OfflineLimitsReplacement {
                previous: changed,
                new: profile
            })
        );
        assert_eq!(sealed_offline_limits(&state).unwrap(), Some(profile));
    }

    #[test]
    fn an_init_naming_no_profile_keeps_the_limits_read_before_it_changed_anything() {
        let recorded = ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 3,
            max_request_lifetime_secs: 7200,
            default_request_lifetime_secs: 600,
        };
        let profile = authored_profile("standard").offline_limits.unwrap();
        assert_eq!(chosen_offline_limits(None, Some(recorded)), Some(recorded));
        assert_eq!(chosen_offline_limits(None, None), None);
        assert_eq!(
            chosen_offline_limits(Some(profile), Some(recorded)),
            Some(profile)
        );
    }

    #[test]
    fn an_init_naming_a_profile_without_limits_keeps_the_limits_the_node_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let node_key = load_node_signing_key(&state).unwrap();
        let changed = ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 3,
            max_request_lifetime_secs: 7200,
            default_request_lifetime_secs: 600,
        };
        seal_current_init_completion_with_limits(
            &state,
            None,
            crate::apply_authority::DocumentSigner::Node(&node_key),
            None,
            Some(changed),
        )
        .unwrap();

        // The same profile, authored without its limits section.
        let source = tmp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        for entry in fs::read_dir(workspace_root().join("bundles")).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            if entry.path().is_dir() && !name.to_string_lossy().starts_with('.') {
                copy_dir_recursive(&entry.path(), &source.join(&name)).unwrap();
            }
        }
        copy_source_seed(&source);
        let profiles = source.join(".ryeos/node/init/profiles");
        let raw = fs::read_to_string(profiles.join("standard.yaml")).unwrap();
        let body = lillux::signature::strip_signature_lines(&raw);
        let without: String = body
            .lines()
            .scan(false, |inside, line| {
                if line.starts_with("offline_limits:") {
                    *inside = true;
                    return Some(None);
                }
                if *inside && line.starts_with(' ') {
                    return Some(None);
                }
                *inside = false;
                Some(Some(format!("{line}\n")))
            })
            .flatten()
            .collect();
        assert!(!without.contains("offline_limits"), "{without}");
        fs::write(
            profiles.join("standard.yaml"),
            lillux::signature::sign_content(&without, &development_signing_key(), "#", None),
        )
        .unwrap();

        opts.source_dir = source;
        opts.substrate_identity = None;
        opts.replace_node_policy_generation = true;
        let again = run_init(&opts).expect("a profile that declares no limits");
        assert_eq!(again.offline_limits_replacement, None);
        assert_eq!(sealed_offline_limits(&state).unwrap(), Some(changed));
    }

    #[test]
    fn a_node_with_a_broken_policy_still_accepts_the_policy_reset() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        // The policy generation the completion records is gone: the full
        // verification refuses, and the repair is an offline request.
        fs::remove_dir_all(ryeos_node_runtime::node_policy::generation::policy_directory(&state))
            .unwrap();
        assert!(verify_init_completion(&state).is_err());
        let image_digest = ["sha256:", "1".repeat(64).as_str()].concat();
        let arguments = serde_json::json!({
            "seed_digest": "a".repeat(64),
            "node_profile": "standard",
            "host_class": "local",
            "substrate_image_digest": image_digest,
            "trust_documents": [],
        });
        let accepted = deliver_as_operator(
            &state,
            "node.reset.policy-generation",
            arguments,
            BTreeMap::from([("policy_generation".to_owned(), "b".repeat(64))]),
            3600,
        )
        .expect("the reset is judged by the recorded limits, not refused for the drift");
        assert_eq!(accepted.operation, "node.reset.policy-generation");
    }

    #[test]
    fn the_new_link_set_by_limits_is_what_the_next_delivery_judges() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let node_key = load_node_signing_key(&state).unwrap();
        let set = |limits| {
            seal_current_init_completion_with_limits(
                &state,
                None,
                crate::apply_authority::DocumentSigner::Node(&node_key),
                None,
                Some(limits),
            )
            .unwrap()
        };
        set(ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 4,
            max_request_lifetime_secs: 600,
            default_request_lifetime_secs: 300,
        });
        let too_long = deliver_as_operator(
            &state,
            "node.allow-restart",
            serde_json::json!({}),
            BTreeMap::new(),
            3600,
        );
        assert!(matches!(
            too_long,
            Err(crate::offline_operation::deliver::DeliveryError::Refused(ref refusal))
                if refusal.reason == crate::offline_operation::contract::RefusalReason::InvalidLifetime
        ));
        set(ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 4,
            max_request_lifetime_secs: 7200,
            default_request_lifetime_secs: 300,
        });
        deliver_as_operator(
            &state,
            "node.allow-restart",
            serde_json::json!({}),
            BTreeMap::new(),
            3600,
        )
        .expect("the next delivery is judged by the new link");
    }

    #[test]
    fn a_confirmed_substrate_image_move_rewrites_the_record_and_reseals_the_completion() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");

        opts.replace_node_policy_generation = true;
        opts.replace_substrate_identity = true;
        opts.confirm_substrate_identity_replacement = true;
        let offered = offered_substrate_identity("2", 1, "local");
        opts.substrate_identity = Some(offered.clone());
        let report = run_init(&opts).expect("confirmed image move");
        assert_eq!(
            report.substrate_image_replacement,
            Some(SubstrateImageReplacement {
                previous_image_digest: format!("sha256:{}", "1".repeat(64)),
                new_image_digest: offered.image_digest.clone(),
            })
        );
        assert_eq!(load_substrate_identity_record(&state).unwrap(), offered);
        assert_eq!(load_verified_substrate_identity(&state).unwrap(), offered);
        assert!(verify_init_completion(&state).unwrap().is_some());
    }

    #[test]
    fn a_confirmed_substrate_replacement_still_refuses_a_protocol_or_host_class_change() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = make_opts(&state, &tmp.path().join("home"));
        run_init(&opts).expect("initial generation");
        let before = fs::read(substrate_identity_path(&state)).unwrap();

        opts.replace_node_policy_generation = true;
        opts.replace_substrate_identity = true;
        opts.confirm_substrate_identity_replacement = true;

        opts.substrate_identity = Some(offered_substrate_identity("2", 2, "local"));
        let error = run_init(&opts).expect_err("a protocol change is refused");
        assert!(format!("{error:#}").contains("protocol"), "{error:#}");

        opts.host_class = Some("other".to_owned());
        opts.substrate_identity = Some(offered_substrate_identity("2", 1, "other"));
        let error = run_init(&opts).expect_err("a host-class change is refused");
        assert!(format!("{error:#}").contains("host class"), "{error:#}");
        assert_eq!(fs::read(substrate_identity_path(&state)).unwrap(), before);
        assert!(verify_init_completion(&state).unwrap().is_some());
    }

    #[test]
    fn the_substrate_replacement_flags_need_each_other_and_the_policy_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut opts = make_opts(&state, &tmp.path().join("home"));

        opts.replace_substrate_identity = true;
        opts.confirm_substrate_identity_replacement = true;
        let error = run_init(&opts).expect_err("no policy replacement");
        assert!(
            format!("{error:#}").contains("only together with --replace-node-policy-generation"),
            "{error:#}"
        );

        opts.replace_node_policy_generation = true;
        opts.confirm_substrate_identity_replacement = false;
        let error = run_init(&opts).expect_err("no confirmation");
        assert!(
            format!("{error:#}").contains("required together"),
            "{error:#}"
        );
        assert!(!substrate_identity_path(&state).exists());

        opts.confirm_substrate_identity_replacement = true;
        opts.substrate_identity = None;
        let error = run_init(&opts).expect_err("no offered identity");
        assert!(
            format!("{error:#}").contains("needs the offered substrate identity"),
            "{error:#}"
        );
        assert!(!substrate_identity_path(&state).exists());
    }

    #[test]
    fn explicit_policy_cut_replaces_a_trusted_predecessor_section_schema() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let opts = make_opts(&state, &user);
        run_init(&opts).expect("initial current generation");

        let identity = ryeos_node_runtime::identity::NodeIdentity::load(
            &state.join(".ryeos/node/identity/private_key.pem"),
        )
        .unwrap();
        let predecessor = serde_json::json!({
            "schema": 1,
            "additional_patterns": [],
        });
        let bytes = ryeos_node_runtime::node_document::render_signed_item(
            "ingest_ignore",
            "policy",
            &predecessor,
            &identity,
        )
        .unwrap();
        fs::write(state.join(".ryeos/node/policies/ingest_ignore.yaml"), bytes).unwrap();

        let error = run_init(&opts).expect_err("ordinary init must not reinterpret schema 1");
        assert!(
            format!("{error:#}").contains("holds a `ingest_ignore` section at schema 1")
                && format!("{error:#}").contains("ryeos node reset policy-generation"),
            "got: {error:#}"
        );

        let mut replacement = opts;
        replacement.replace_node_policy_generation = true;
        run_init(&replacement).expect("explicit schema cut replaces predecessor generation");

        let trust = TrustStore::load_node_registry(&state).unwrap();
        let current = ryeos_node_runtime::node_policy::generation::load_optional_policy_generation(
            &state,
            &trust,
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )
        .unwrap()
        .expect("current policy generation");
        assert_eq!(
            current.policies()["ingest_ignore"]["schema"],
            serde_json::json!(2)
        );
    }

    #[test]
    fn explicit_policy_cut_requires_an_existing_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let mut opts = make_opts(&tmp.path().join("state"), &tmp.path().join("home"));
        opts.replace_node_policy_generation = true;
        let error = run_init(&opts).expect_err("schema cut must not become initial publication");
        assert!(format!("{error:#}").contains("no existing policy generation"));
    }

    #[test]
    fn run_init_fails_when_selected_node_profile_is_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        copy_dir_recursive(&workspace_root().join("bundles/core"), &source.join("core"))
            .expect("copy core bundle");
        copy_source_seed(&source);
        fs::remove_file(source.join(".ryeos/node/init/profiles/standard.yaml"))
            .expect("remove selected node profile");

        let state = tmp.path().join("state");
        let opts = InitOptions {
            app_root: state,
            bind: None,
            uds_path: None,
            source_dir: source,
            trust_files: vec![dev_trust_file()],
            node_profile: Some("standard".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: Some(
                SubstrateIdentity::new(
                    format!("sha256:{}", "1".repeat(64)),
                    1,
                    Some("standard".to_owned()),
                    Some("local".to_owned()),
                )
                .unwrap(),
            ),
            replace_node_policy_generation: false,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        };

        let err = run_init(&opts).expect_err("missing seed must fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("standard.yaml") || msg.contains("node init profile"),
            "got: {msg}"
        );
    }

    #[test]
    fn run_init_requires_explicit_trust_for_dev_signed_source() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let opts = InitOptions {
            app_root: state,
            bind: None,
            uds_path: None,
            source_dir: workspace_root().join("bundles"),
            trust_files: vec![],
            node_profile: Some("standard".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: Some(
                SubstrateIdentity::new(
                    format!("sha256:{}", "1".repeat(64)),
                    1,
                    Some("standard".to_owned()),
                    Some("local".to_owned()),
                )
                .unwrap(),
            ),
            replace_node_policy_generation: false,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        };

        let err = run_init(&opts).expect_err("dev source without explicit trust must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("not trusted") || msg.contains("signature"),
            "got: {msg}"
        );
    }

    #[test]
    fn run_init_accepts_explicit_trust_for_dev_signed_source() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let user = tmp.path().join("home");
        let report = run_init(&make_opts(&state, &user)).expect("init with explicit trust");
        assert!(
            !report.bundles_installed.is_empty(),
            "bundles should install"
        );
    }

    #[test]
    fn discover_bundles_finds_core_and_workflow_bundles() {
        let bundles = discover_bundles(&workspace_root().join("bundles")).unwrap();
        let names: Vec<&str> = bundles.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"core"), "must find core: {:?}", names);
        for name in ["knowledge", "directive", "graph", "ryeos-docs"] {
            assert!(names.contains(&name), "must find {name}: {:?}", names);
        }
        assert!(
            !names.contains(&"standard"),
            "the standard bundle no longer exists: {:?}",
            names
        );
    }

    fn create_discoverable_bundle(path: &Path) {
        let ai_dir = path.join(ryeos_engine::AI_DIR);
        fs::create_dir_all(&ai_dir).unwrap();
        fs::write(ai_dir.join("manifest.yaml"), "name: fixture\n").unwrap();
    }

    #[test]
    fn discover_bundles_skips_hidden_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        // A hidden published tree is still skipped.
        let hidden = tmp.path().join(".hidden");
        create_discoverable_bundle(&hidden);
        // Create a valid published bundle.
        let valid = tmp.path().join("my-bundle");
        create_discoverable_bundle(&valid);

        let bundles = discover_bundles(tmp.path()).unwrap();
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].0, "my-bundle");
    }

    #[test]
    fn discover_bundles_skips_non_bundle_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        // Dir without a published manifest — not a bundle.
        fs::create_dir_all(tmp.path().join("not-a-bundle")).unwrap();
        // Valid published bundle.
        let valid = tmp.path().join("real-bundle");
        create_discoverable_bundle(&valid);

        let bundles = discover_bundles(tmp.path()).unwrap();
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].0, "real-bundle");
    }

    #[test]
    fn discover_bundles_fails_on_missing_dir() {
        let result = discover_bundles(Path::new("/nonexistent/path"));
        assert!(result.is_err());
    }

    #[test]
    fn discover_bundles_skips_invalid_names() {
        let tmp = tempfile::tempdir().unwrap();
        // Invalid names
        for invalid in &["has.dot", "UPPER", "has space", "has/slash"] {
            create_discoverable_bundle(&tmp.path().join(invalid));
        }
        // Valid name
        create_discoverable_bundle(&tmp.path().join("valid-bundle"));

        let bundles = discover_bundles(tmp.path()).unwrap();
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].0, "valid-bundle");
    }

    #[test]
    fn discover_bundles_skips_release_source_only_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let ai_dir = tmp.path().join("prototype").join(ryeos_engine::AI_DIR);
        fs::create_dir_all(&ai_dir).unwrap();
        fs::write(ai_dir.join("manifest.source.yaml"), "name: prototype\n").unwrap();

        assert!(discover_bundles(tmp.path()).unwrap().is_empty());
    }

    #[test]
    fn valid_bundle_name_rules() {
        assert!(is_valid_bundle_name("core"));
        assert!(is_valid_bundle_name("standard"));
        assert!(is_valid_bundle_name("my-bundle_v2"));
        assert!(is_valid_bundle_name("a"));
        assert!(!is_valid_bundle_name(""));
        assert!(!is_valid_bundle_name("has.dot"));
        assert!(!is_valid_bundle_name("UPPER"));
        assert!(!is_valid_bundle_name("has space"));
        assert!(!is_valid_bundle_name(&"x".repeat(65)));
    }

    // ── Manifest tests ──────────────────────────────────────────────

    fn materialize_test_manifest(bundle: &Path, name: &str) {
        let ai_dir = bundle.join(ryeos_engine::AI_DIR);
        let source: BundleManifestSource =
            serde_yaml::from_str(&fs::read_to_string(ai_dir.join("manifest.source.yaml")).unwrap())
                .unwrap();
        let manifest = materialize_manifest(source, &ai_dir, name).unwrap();
        fs::write(
            ai_dir.join("manifest.yaml"),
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

    #[test]
    fn validate_dependencies_core_and_workflow_bundles_ok() {
        let root = workspace_root();
        let bundles = ["core", "knowledge", "directive", "graph"]
            .into_iter()
            .map(|name| (name.to_string(), root.join("bundles").join(name)))
            .collect::<Vec<_>>();
        assert!(
            validate_manifest_dependencies(&bundles).is_ok(),
            "all bundle dependencies should be satisfied"
        );
    }

    #[test]
    fn validate_dependencies_fails_with_missing_provider() {
        let tmp = tempfile::tempdir().unwrap();

        // Create a bundle that requires "magic" kind — nothing provides it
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
        // No generated manifest: dependency validation must fail closed.
        let bare = tmp.path().join("bare");
        fs::create_dir_all(bare.join(".ryeos")).unwrap();

        let bundles = vec![("bare".to_string(), bare)];
        let error = validate_manifest_dependencies(&bundles).unwrap_err();
        assert!(format!("{error:#}").contains("required generated"));
    }

    #[test]
    fn validate_dependencies_self_provide_allowed() {
        let tmp = tempfile::tempdir().unwrap();
        // Bundle provides and requires the same kind — self-sufficient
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

        // Provider bundle — has a kind schema for "alpha"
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

        // Consumer bundle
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

    // ── Follow-up tests (2.1, 2.2, 2.3) ───────────────────────────

    #[test]
    fn manifest_name_must_match_bundle_directory() {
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
    fn run_init_aborts_before_install_on_unadmitted_source_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");

        // Create a source dir with a bundle that requires an unsatisfied kind
        let source = tmp.path().join("source");
        copy_source_seed(&source);
        let needy = source.join("needy");
        fs::create_dir_all(needy.join(".ryeos")).unwrap();
        // Need a PUBLISHER_TRUST.toml for the bundle (copy from dev keys)
        let dev_trust = workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
        if dev_trust.exists() {
            fs::copy(&dev_trust, needy.join("PUBLISHER_TRUST.toml")).unwrap();
        }
        fs::write(
            needy.join(".ryeos/manifest.source.yaml"),
            "name: needy\nversion: '1.0'\nrequires_kinds:\n  - nonexistent-kind\n",
        )
        .unwrap();
        materialize_test_manifest(&needy, "needy");
        // Signed with the development key the node trusts, as a source bundle
        // is, so init reaches the generation admission this test is about.
        let manifest = needy.join(".ryeos/manifest.yaml");
        let body = fs::read_to_string(&manifest).unwrap();
        fs::write(
            &manifest,
            lillux::signature::sign_content(&body, &development_signing_key(), "#", None),
        )
        .unwrap();

        let opts = InitOptions {
            app_root: state.clone(),
            bind: None,
            uds_path: None,
            source_dir: source,
            trust_files: vec![dev_trust_file()],
            node_profile: Some("standard".to_owned()),
            host_class: Some("local".to_owned()),
            substrate_identity: Some(
                SubstrateIdentity::new(
                    format!("sha256:{}", "1".repeat(64)),
                    1,
                    Some("standard".to_owned()),
                    Some("local".to_owned()),
                )
                .unwrap(),
            ),
            replace_node_policy_generation: false,
            policy_carry: Default::default(),
            replace_substrate_identity: false,
            confirm_substrate_identity_replacement: false,
            invalidate_bindings: Vec::new(),
            skip_preflight: true,
        };

        let result = run_init(&opts);
        assert!(result.is_err(), "init should fail before source mutation");
        let err_msg = format!("{:?}", result.unwrap_err());
        assert!(
            err_msg.contains("requires bundle") || err_msg.contains("nonexistent-kind"),
            "error should identify the unadmitted source generation: {err_msg}"
        );

        // Critical: no bundles should be installed (non-mutating failure)
        let bundles_dir = state.join(".ryeos/bundles");
        if bundles_dir.exists() {
            let installed: Vec<_> = fs::read_dir(&bundles_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .collect();
            assert!(
                installed.is_empty(),
                "no bundles should be installed on dep failure, found: {:?}",
                installed
                    .iter()
                    .map(|e| e.path().display().to_string())
                    .collect::<Vec<_>>()
            );
        }

        // No registrations written
        let regs_dir = state.join(".ryeos/node/bundles");
        if regs_dir.exists() {
            let regs: Vec<_> = fs::read_dir(&regs_dir)
                .unwrap()
                .filter_map(|e| {
                    let e = e.ok()?;
                    if e.path()
                        .extension()
                        .map(|ext| ext == "yaml")
                        .unwrap_or(false)
                    {
                        Some(e)
                    } else {
                        None
                    }
                })
                .collect();
            assert!(
                regs.is_empty(),
                "no registrations should exist on dep failure"
            );
        }
    }

    // ── Generated-manifest tests: derive, materialize, source split ──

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
        // Workflow kinds are NOT in core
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
            runtime_authority: Default::default(),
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
    fn parse_manifest_rejects_source_only_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("dev-bundle");
        let ai_dir = bundle.join(".ryeos");
        fs::create_dir_all(ai_dir.join("node/engine/kinds/custom")).unwrap();
        fs::write(
            ai_dir.join("node/engine/kinds/custom/custom.kind-schema.yaml"),
            "kind: config\ndirectory: custom\nextensions: []\n",
        )
        .unwrap();
        // No .ryeos/manifest.yaml (not published), only source
        fs::write(
            ai_dir.join("manifest.source.yaml"),
            "name: dev-bundle\nversion: '0.1'\ndescription: 'dev test'\nrequires_kinds: []\n",
        )
        .unwrap();

        let error = parse_manifest(&bundle, "dev-bundle").unwrap_err();
        assert!(error.to_string().contains("required generated"));
    }

    #[test]
    fn parse_manifest_reads_generated_and_ignores_source() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("pub-bundle");
        let ai_dir = bundle.join(".ryeos");
        fs::create_dir_all(&ai_dir).unwrap();
        // Generated manifest (simulates publish output — not signed here, just the body)
        fs::write(
            ai_dir.join("manifest.yaml"),
            "name: pub-bundle\nversion: '2.0'\nprovides_kinds:\n  - published-kind\nrequires_kinds: []\n",
        )
        .unwrap();
        // Source exists too but should be ignored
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

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| p.join("bundles").is_dir())
            .expect("workspace root with bundles/ directory")
            .to_path_buf()
    }
}

#[cfg(test)]
#[path = "init/bundle_judge_tests.rs"]
mod bundle_judge_tests;
#[cfg(test)]
#[path = "init/completion_seal_tests.rs"]
mod completion_seal_tests;
#[cfg(test)]
#[path = "init/genesis_admit_tests.rs"]
mod genesis_admit_tests;
#[cfg(test)]
#[path = "init/genesis_init_tests.rs"]
mod genesis_init_tests;
#[cfg(test)]
#[path = "init/profile_missing_tests.rs"]
mod profile_missing_tests;
#[cfg(test)]
#[path = "init/start_kind_tests.rs"]
mod start_kind_tests;
