//! The engine a person's launch resolves through.
//!
//! A person's own bundles join that person's launches only. At each launch
//! the person's registrations are read and judged again: they join when the
//! launch's own grant still allows an own-space install, through the one
//! check, and are dropped (lapsed) when it does not. The digest of the grant
//! the install was made under is kept in the record only to say who installed
//! it; it never decides whether a bundle joins.
//!
//! A person with no own bundles gets the engine unchanged. A registration that
//! cannot be read refuses the launch typed and never falls back to the
//! node-wide engine. A run already going keeps the engine it started with.

use std::sync::Arc;

use ryeos_engine::engine::Engine;
use ryeos_engine::item_resolution::RegisteredBundleRoot;
use ryeos_node_runtime::own_bundle_registrations::{
    OWN_BUNDLE_REGISTRATIONS_UNREADABLE, read_own_bundle_registrations,
};

use crate::engine_cache::{BuildWaitError, CacheKey};
use crate::launch_authority::{GrantReader, LaunchInputs, LaunchRefusal, judge_launch};
use crate::state::AppState;

/// What the own-space install is judged on: the capability of the install
/// service, at the scope the person's grant holds it.
pub const OWN_SPACE_INSTALL_CAPABILITY: &str = "ryeos.execute.service.bundle/install-own";

/// The typed code for an item that only a lapsed own bundle supplied.
pub const OWN_BUNDLE_ADMISSION_LAPSED: &str = "own_bundle_admission_lapsed";

/// Why a person's engine could not be made.
#[derive(Debug)]
pub enum OwnBundleEngineError {
    /// The person's registrations, or the check on the launch's grant, could
    /// not be read: the launch is refused (`own_bundle_registrations_unreadable`).
    Unreadable(String),
    /// A bundle has the name of a node bundle or of another own bundle.
    Shadowed(ryeos_engine::error::EngineError),
}

impl OwnBundleEngineError {
    /// The typed code the refusal answers with.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unreadable(_) => OWN_BUNDLE_REGISTRATIONS_UNREADABLE,
            Self::Shadowed(_) => "own_bundle_shadowed",
        }
    }
}

impl std::fmt::Display for OwnBundleEngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(cause) => f.write_str(cause),
            Self::Shadowed(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for OwnBundleEngineError {}

impl From<BuildWaitError> for OwnBundleEngineError {
    fn from(error: BuildWaitError) -> Self {
        Self::Unreadable(error.to_string())
    }
}

/// The trust store registrations are read under: the node's own key and no
/// other, whatever else the node's trust store holds. Registrations are
/// node-signed and nothing else.
pub fn node_signer_trust(state: &AppState) -> ryeos_engine::trust::TrustStore {
    ryeos_engine::trust::TrustStore::from_signers(vec![ryeos_engine::trust::TrustedSigner {
        fingerprint: state.identity.fingerprint().to_owned(),
        verifying_key: state.identity.verifying_key().clone(),
        label: Some("node".to_owned()),
    }])
}

/// What the launch's judgement decided about a person's own bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnBundleOutcome {
    /// The grant allows an own-space install: the bundles join.
    Joined,
    /// It does not: the bundles lapse.
    Lapsed,
}

impl OwnBundleOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Joined => "joined",
            Self::Lapsed => "lapsed",
        }
    }
}

/// The cache key of a person's engine: the node generation, the engine it was
/// derived from, the person, the digest of the grant the launch was judged on
/// (so a person revoked and granted again does not get back an engine built
/// for the earlier grant), and the outcome of the judgement (a role edit
/// changes the outcome and neither the generation nor the grant file, so the
/// outcome is part of the key; the judgement itself runs fresh every launch).
pub fn own_bundle_cache_key(
    generation: u64,
    base_identity: &str,
    owner: &str,
    launch_grant_digest: &str,
    outcome: OwnBundleOutcome,
) -> CacheKey {
    CacheKey {
        system_install_generation: generation,
        snapshot_hash: format!(
            "own-bundles:{base_identity}:{owner}:{launch_grant_digest}:{}",
            outcome.as_str()
        ),
    }
}

/// The engine `acting_principal`'s launch resolves through, derived from
/// `base` (the engine the request already has). `base_identity` names it in
/// the cache key (a snapshot hash, or empty for the live engine).
pub fn engine_for_person(
    state: &AppState,
    base: &Arc<Engine>,
    base_identity: &str,
    acting_principal: &str,
) -> Result<Arc<Engine>, OwnBundleEngineError> {
    let fingerprint = acting_principal
        .strip_prefix("fp:")
        .unwrap_or(acting_principal);
    if lillux::crypto::Fingerprint::parse(fingerprint).is_err() {
        // A principal that is not a key owns no bundles.
        return Ok(Arc::clone(base));
    }
    let owner = match state
        .engine
        .trust_store
        .owner_for(&format!("fp:{fingerprint}"))
    {
        Ok(owner) => owner.principal,
        Err(ryeos_engine::trust::OwnerRefusal::NotAFingerprint(_)) => {
            return Ok(Arc::clone(base));
        }
        Err(refusal) => {
            return Err(OwnBundleEngineError::Unreadable(format!(
                "{OWN_BUNDLE_REGISTRATIONS_UNREADABLE}: the owner of {acting_principal} cannot be resolved: {refusal}"
            )));
        }
    };
    let owner_text = owner.as_text();
    let node_signer = node_signer_trust(state);
    let registrations = read_own_bundle_registrations(
        &state.config.app_root,
        &owner_text,
        &node_signer,
        state.identity.fingerprint(),
    )
    .map_err(|error| OwnBundleEngineError::Unreadable(format!("{error:#}")))?;
    if registrations.is_empty() {
        return Ok(Arc::clone(base));
    }
    let reader = GrantReader::from_state(state);
    let grant = ryeos_node_runtime::identity::load_grant_through_end(
        fingerprint,
        reader.authorized_keys_dir,
        reader.node,
    )
    .map_err(|error| OwnBundleEngineError::Unreadable(format!("{error:#}")))?;
    let Some(grant) = grant else {
        // No grant: nothing joins.
        return Ok(Arc::clone(base));
    };
    let inputs = LaunchInputs {
        acting_principal: format!("fp:{fingerprint}"),
        capabilities: vec![OWN_SPACE_INSTALL_CAPABILITY.to_owned()],
        owner: Ok(ryeos_runtime::grant_check::Owner::Known(owner)),
        request_facts: None,
    };
    match judge_launch(&reader, &inputs) {
        Ok(()) => {}
        Err(LaunchRefusal::Refused { .. }) => {
            // A lapse drops the bundles, nothing else: the person's engine is
            // the node's with the lapsed bundles remembered, so an item only
            // one of them held fails typed.
            let lapsed = bundle_roots(&registrations);
            let key = own_bundle_cache_key(
                state.engine_cache.system_install_generation(),
                base_identity,
                &owner_text,
                &grant.source_file_hash,
                OwnBundleOutcome::Lapsed,
            );
            return state.engine_cache.get_or_insert_with(
                key,
                || -> Result<(Arc<Engine>, Option<Arc<crate::temp_dir_guard::TempDirGuard>>), OwnBundleEngineError> {
                    Ok((Arc::new(base.with_lapsed_own_bundles(lapsed)), None))
                },
            );
        }
        Err(LaunchRefusal::Unavailable(cause)) => {
            return Err(OwnBundleEngineError::Unreadable(format!(
                "{OWN_BUNDLE_REGISTRATIONS_UNREADABLE}: the launch's grant could not be judged: {cause}"
            )));
        }
    }
    let roots = bundle_roots(&registrations);
    let key = own_bundle_cache_key(
        state.engine_cache.system_install_generation(),
        base_identity,
        &owner_text,
        &grant.source_file_hash,
        OwnBundleOutcome::Joined,
    );
    state.engine_cache.get_or_insert_with(
        key,
        || -> Result<(Arc<Engine>, Option<Arc<crate::temp_dir_guard::TempDirGuard>>), OwnBundleEngineError> {
            let derived = base
                .with_own_bundle_roots(&roots)
                .map_err(OwnBundleEngineError::Shadowed)?;
            Ok((Arc::new(derived), None))
        },
    )
}

fn bundle_roots(
    registrations: &[ryeos_node_runtime::own_bundle_registrations::OwnBundleRegistration],
) -> Vec<RegisteredBundleRoot> {
    registrations
        .iter()
        .map(|registration| RegisteredBundleRoot {
            name: registration.name.clone(),
            canonical_root: registration.path.clone(),
            owned_namespaces: Vec::new(),
        })
        .collect()
}

#[cfg(test)]
mod tests;
