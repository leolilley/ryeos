//! Replacing an installed publication-lane bundle with a newer publication of
//! the same name, at apply.
//!
//! The update rules are the pure ones in [`ryeos_bundle::update`]. This module
//! reads what they judge from the node as it stands: the installed bundle's
//! lane marker and the other installed bundles' manifests. Two steps run, both
//! under the registry lock the install holds. The first judges the marker
//! against the target's, before any byte is copied. The second reads the
//! install's own copy of the target: its manifest signer is still admitted,
//! and no other installed bundle is left requiring a version it does not
//! satisfy. A refusal is an [`ApplyRefusal`] and changes nothing.

use std::path::Path;

use anyhow::{Context as _, Result};
use ryeos_bundle::update::{
    LaneCoordinate, UpdateVerdict, judge_update, refuse_stranding_dependents,
};
use ryeos_engine::trust::{BundleLane, TrustStore};
use ryeos_node::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};

use super::bundle_install::LaneInstall;

/// What a name is registered as on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Held {
    /// No registration holds the name.
    Absent,
    /// A native install holds it.
    Native,
    /// A publication-lane bundle holds it, with its marker.
    Laned(BundleLane),
}

/// What `name` is registered as, read through the verified registrations with
/// no lane audit: a laned bundle the boot audit skips is still laned.
pub(crate) fn held_registration(
    app_root: &Path,
    trust_store: &TrustStore,
    name: &str,
) -> Result<Held> {
    let records = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store,
    }
    .load_registrations()
    .context("load current bundle registrations to read the lane marker")?;
    Ok(
        match records.into_iter().find(|record| record.name == name) {
            None => Held::Absent,
            Some(record) => match record.lane {
                None => Held::Native,
                Some(marker) => Held::Laned(marker),
            },
        },
    )
}

pub(crate) fn coordinate(marker: &BundleLane) -> LaneCoordinate {
    LaneCoordinate {
        publisher_fingerprint: marker.publisher_fingerprint.clone(),
        node_fingerprint: marker.node_fingerprint.clone(),
        index_sequence: marker.index_sequence,
        version: marker.bundle_version.clone(),
        record_hash: marker.record_hash.clone(),
    }
}

fn refusal(code: ApplyRefusalCode, detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ApplyRefusal::new(code, detail))
}

/// Judge replacing the installed bundle `name` with the stage whose lane
/// marker is `target`, against the installed marker as it stands now.
/// `allow_rollback` lifts only the version order; the publisher, the node, the
/// index sequence floor and one version meaning one record are never lifted.
pub(crate) fn judge_lane_update(
    app_root: &Path,
    trust_store: &TrustStore,
    name: &str,
    target: &LaneInstall,
    allow_rollback: bool,
) -> Result<()> {
    let installed = match held_registration(app_root, trust_store, name)? {
        Held::Absent => {
            return Err(refusal(
                ApplyRefusalCode::BundleNotInstalled,
                format!("`{name}` is not installed, so there is nothing to replace"),
            ));
        }
        Held::Native => {
            return Err(refusal(
                ApplyRefusalCode::LaneNameRefused,
                format!(
                    "bundle '{name}' is registered on this node by a native install; a publication never takes or replaces a natively installed name"
                ),
            ));
        }
        Held::Laned(marker) => marker,
    };
    match judge_update(
        name,
        &coordinate(&installed),
        &coordinate(&target.marker),
        allow_rollback,
    ) {
        Ok(UpdateVerdict::Replace) => Ok(()),
        Ok(UpdateVerdict::AlreadyCurrent) => Err(refusal(
            ApplyRefusalCode::UpdateAlreadyCurrent,
            format!(
                "`{name}` {} is installed from this publication record; there is nothing to apply",
                installed.bundle_version
            ),
        )),
        Err(update_refusal) => Err(rule_refusal(&update_refusal)),
    }
}

/// The requirements of every other installed bundle, read from its installed
/// verified manifest: what replacing `name` must not leave unmet. A bundle
/// whose manifest does not verify is not running and requires nothing.
pub(crate) fn installed_dependents(
    app_root: &Path,
    trust_store: &TrustStore,
    name: &str,
) -> Result<
    Vec<(
        String,
        Vec<ryeos_engine::bundle_requirement::BundleRequirement>,
    )>,
> {
    let records = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store,
    }
    .load_registrations()
    .context("load current bundle registrations to find the dependents")?;
    Ok(records
        .into_iter()
        .filter(|record| record.name != name)
        .filter_map(|record| {
            ryeos_bundle::manifest::load_verified_manifest(
                &record.path.join(ryeos_engine::AI_DIR),
                &record.name,
                trust_store,
            )
            .ok()
            .map(|verified| (record.name, verified.manifest.requires_bundles))
        })
        .collect())
}

/// What the install's own copy of the target (`staging`) must still satisfy:
/// its manifest is signed by a key this node admits for bundle manifests, and
/// every other installed bundle that requires `name` is satisfied by the
/// target's version. The dependents' requirements come from their installed
/// verified manifests; one whose manifest does not verify is not running and
/// requires nothing.
pub(crate) fn refuse_update_target(
    app_root: &Path,
    trust_store: &TrustStore,
    name: &str,
    staging: &Path,
) -> Result<()> {
    let target = ryeos_bundle::manifest::load_verified_manifest(
        &staging.join(ryeos_engine::AI_DIR),
        name,
        trust_store,
    )
    .context("read the manifest of the staged update")?;
    if !super::bundle_pull::publisher_admitted(trust_store, &target.signer_fingerprint) {
        return Err(refusal(
            ApplyRefusalCode::PublisherStandingRefused,
            format!(
                "the manifest of the update is signed by fp:{}, which this node no longer admits for bundle manifests",
                target.signer_fingerprint
            ),
        ));
    }
    let dependents = installed_dependents(app_root, trust_store, name)?;
    refuse_stranding_dependents(
        name,
        &target.manifest.version,
        dependents
            .iter()
            .map(|(dependent, requires)| (dependent.as_str(), requires.as_slice())),
    )
    .map_err(|stranded| rule_refusal(&stranded))
}

/// The apply refusal for one update rule, under the rule's own typed code.
fn rule_refusal(rule: &ryeos_bundle::update::UpdateRefusal) -> anyhow::Error {
    match ApplyRefusalCode::parse(rule.code()) {
        Some(code) => refusal(code, rule.to_string()),
        None => anyhow::anyhow!("update rule `{}` has no apply refusal code", rule.code()),
    }
}
