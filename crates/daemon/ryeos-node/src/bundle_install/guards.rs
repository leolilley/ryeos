use std::path::Path;

use anyhow::{Context, Result};

use ryeos_engine::trust::TrustStore;

use super::plan::AdmittedStaging;

/// A keyless route that a running node's policy does not name has no limits,
/// so it is not served.
pub const PUBLIC_ROUTE_LIMITS_MISSING: &str = "public_route_limits_missing";

/// Refuse a bundle whose keyless routes (`auth: none`) the node would not
/// serve because its current `public_routes` policy does not name them. Every
/// such route is named in the refusal; an incomplete list is refused whole.
pub fn refuse_unadmitted_public_routes(
    routes: &[ryeos_engine::route_raw::RawRouteSpec],
    candidate_root: &Path,
    policy: &ryeos_node_runtime::node_policy::sections::public_routes::PublicRoutesPolicy,
) -> Result<()> {
    let candidate: Vec<&ryeos_engine::route_raw::RawRouteSpec> = routes
        .iter()
        .filter(|route| route.auth == "none" && route.source_file.starts_with(candidate_root))
        .collect();
    let mut not_named: Vec<String> = candidate
        .iter()
        .filter(|route| policy.limits_for(&route.id).is_none())
        .map(|route| route.id.clone())
        .collect();
    not_named.sort();
    if !not_named.is_empty() {
        return Err(ryeos_app::handler_error::HandlerError::Structured {
            code: PUBLIC_ROUTE_LIMITS_MISSING.to_owned(),
            status: 422,
            body: serde_json::json!({
                "code": PUBLIC_ROUTE_LIMITS_MISSING,
                "error": "these routes are keyless, and this node's public_routes policy does not name them; name every one with its limits before installing the bundle",
                "routes": not_named,
            }),
        }
        .into());
    }
    Ok(())
}

/// Refuse a staged bundle generation that strands an installed binding the
/// operator did not name, as a typed HTTP 409.
pub fn check_staged_bindings(
    admitted: &AdmittedStaging,
    node_trust_store: &TrustStore,
    invalidate: &[ryeos_app::node_config::coherence::BindingRef],
) -> Result<Vec<ryeos_app::node_config::coherence::BindingRef>> {
    ryeos_app::node_config::coherence::check_bundle_replacement(
        &admitted.snapshot,
        &admitted.current,
        &admitted.prospective,
        node_trust_store,
        invalidate,
    )
    .map_err(|error| {
        match error.downcast_ref::<ryeos_app::node_config::coherence::ReplacementBindingRefusal>() {
            Some(refusal) => refusal.handler_error().into(),
            None => error,
        }
    })
}

/// The replacement guard, read from the registrations without the lane
/// audit: a laned bundle is never replaced, and a laned install never takes a
/// name a native install holds, so a laned apply with `replace` cannot write a
/// lane marker over a native registration.
pub fn replacement_guard(
    app_root: &Path,
    trust_store: &TrustStore,
    name: &str,
    laned: bool,
) -> Result<()> {
    ryeos_app::bundle_transaction::refuse_laned_replacement(app_root, trust_store, name)?;
    if laned {
        ryeos_app::bundle_transaction::refuse_native_holder(app_root, trust_store, name)?;
    }
    Ok(())
}

/// The lane rule on requirements, read under the registry lock from the
/// registrations as they stand: a native bundle never requires a
/// publication-lane bundle. `staging` is the install's own admitted copy of
/// `name`, whose verified manifest gives what it requires; each other
/// registration's requirements come from its installed verified manifest, and
/// one whose manifest does not verify requires nothing (it is not running).
/// A publication-lane bundle must also find each bundle it requires
/// installed at a satisfying version. Its kinds are judged again only for an
/// update, against `node_kind` (a first install's kinds were judged at the
/// pull).
pub fn lane_requirement_guard(
    app_root: &Path,
    trust_store: &TrustStore,
    name: &str,
    staging: &Path,
    laned: bool,
    node_kind: Option<&dyn Fn(&str) -> ryeos_bundle::requirements::NodeKind>,
) -> Result<()> {
    use ryeos_bundle::requirements::{
        Installed, Registered, refuse_native_requiring_laned, refuse_unmet_bundle_requirements,
        refuse_unmet_requirements,
    };
    let staged = ryeos_bundle::manifest::load_verified_manifest(
        &staging.join(ryeos_engine::AI_DIR),
        name,
        trust_store,
    )
    .context("read the requirements of the staged bundle manifest")?
    .manifest;
    let requires: Vec<String> = staged
        .requires_bundles
        .iter()
        .map(|requirement| requirement.name.clone())
        .collect();
    let mut registered = Vec::new();
    let mut installed = std::collections::BTreeMap::new();
    for record in (ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store,
    })
    .load_registrations()
    .context("load current bundle registrations to check lane requirements")?
    {
        let verified = ryeos_bundle::manifest::load_verified_manifest(
            &record.path.join(ryeos_engine::AI_DIR),
            &record.name,
            trust_store,
        );
        let (held, record_requires) = match verified {
            Ok(verified) => (
                Installed::Admitted {
                    version: verified.manifest.version,
                },
                verified
                    .manifest
                    .requires_bundles
                    .into_iter()
                    .map(|requirement| requirement.name)
                    .collect(),
            ),
            Err(error) => (
                Installed::NotAdmitted {
                    reason: format!("its manifest does not verify: {error:#}"),
                },
                Vec::new(),
            ),
        };
        // The bundle being replaced does not meet its replacement's
        // requirements.
        if record.name != name {
            installed.insert(record.name.clone(), held);
        }
        registered.push(Registered {
            requires: record_requires,
            laned: record.lane.is_some(),
            name: record.name,
        });
    }
    refuse_native_requiring_laned(name, &requires, laned, &registered).map_err(|refusal| {
        anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
            ryeos_bundle::requirements::NATIVE_REQUIRES_PUBLICATION_BUNDLE,
            409,
            refusal.to_string(),
        ))
    })?;
    // A publication-lane bundle was pulled only once every bundle it requires
    // was installed or planned before it; at install each must be installed,
    // at a satisfying version. The kinds were judged at the pull against the
    // running node; a first install does not judge them again, and an update
    // does (`node_kind`).
    if laned {
        match node_kind {
            Some(node_kind) => refuse_unmet_requirements(&staged, &installed, node_kind),
            None => refuse_unmet_bundle_requirements(&staged, &installed),
        }
        .map_err(|refusal| {
            anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
                refusal.code(),
                409,
                refusal.to_string(),
            ))
        })?;
    }
    Ok(())
}

/// Whether `error` is a refusal on requirements: the lane rule, or a
/// publication-lane bundle whose required bundles are not installed.
pub fn is_lane_requirement_refusal(error: &anyhow::Error) -> bool {
    matches!(
        ryeos_app::handler_error::extract_handler_error(error),
        Some(ryeos_app::handler_error::HandlerError::Structured { code, .. })
            if code == ryeos_bundle::requirements::NATIVE_REQUIRES_PUBLICATION_BUNDLE
                || code == ryeos_bundle::requirements::MISSING_DEPENDENCY
                || code == ryeos_bundle::requirements::DEPENDENCY_UNSATISFIABLE
    )
}

/// Judge every signer in an install's own copy as the trust store stands now.
/// The refusal is `publisher_standing_refused`, whose text names the check's
/// own code. A local source has no manifest and is judged the same way.
pub fn refuse_signers_without_standing(trust: &TrustStore, copy: &Path) -> Result<()> {
    use crate::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};

    ryeos_bundle::signer_standing::check_signer_standing(trust, None, Some(copy)).map_err(
        |refusal| {
            anyhow::Error::new(ApplyRefusal::new(
                ApplyRefusalCode::PublisherStandingRefused,
                refusal.to_string(),
            ))
        },
    )
}
