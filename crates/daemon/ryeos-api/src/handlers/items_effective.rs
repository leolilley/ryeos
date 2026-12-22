//! `items.effective` — resolve, verify, compose, and return an effective item.
//!
//! Works for any item kind (executable or not). The engine owns the
//! resolution/trust/composition semantics; this handler is intentionally
//! only a typed service wrapper — plus, for surfaces, the server-side
//! view embedding (`crate::surface_views`) so clients receive surfaces
//! with their bound views already resolved.
//!
//! ## Error codes
//!
//! The handler maps engine errors to `HandlerError` variants whose messages
//! carry a stable prefix that clients can branch on:
//!
//! | Prefix | HTTP | Meaning |
//! |--------|------|---------|
//! | `invalid canonical ref` | 400 | Malformed canonical ref string |
//! | `wrong_kind:` | 400 | `expected_kind` guard failed |
//! | `untrusted:` | 403 | Signer not in trust store |
//! | `composition_failed:` | 400 | Composer chain error |
//! | `parse_failed:` | 400 | Parser produced invalid output |
//! | `contract_violation:` | 400 | Structured envelope — see below |
//! | (none) | 404 | Item not found in any space |
//! | (none) | 500 | Unexpected internal error |
//!
//! ## Contract violation envelope
//!
//! When the composed value fails validation against the kind's contract,
//! the response is a structured JSON object:
//!
//! ```text
//! {
//!   "error": "<summary message>",
//!   "error_code": "contract_violation",
//!   "details": {
//!     "errors": [
//!       { "path": "<field>", "code": "<code>", "expected": "<...>", "found": "<...>" },
//!       ...
//!     ],
//!     "warnings": [
//!       { "path": "<field>", "code": "<code>", "expected": "<...>", "found": "<...>" },
//!       ...
//!     ]
//!   }
//! }
//! ```

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::event_store_service::EventReplayParams;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::engine::{EffectiveItem, EffectiveItemDiagnostic, EffectiveItemRequest};
use ryeos_engine::error::EngineError;
use ryeos_engine::resolution::{
    AsLaunchedResolutionDigest, ResolutionDigestNode, ResolutionOutput, ResolutionProvenance,
    ResolvedAncestor, TrustClass,
};
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::events::RuntimeEventType;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Canonical item ref to resolve, e.g. "surface:ryeos/ui/base".
    pub canonical_ref: String,

    /// Optional project path for project-space resolution.
    /// When absent, only bundle roots are searched.
    #[serde(default)]
    pub project_path: Option<String>,

    /// Optional guardrail for clients that know which kind they expect.
    #[serde(default)]
    pub expected_kind: Option<String>,

    /// Thread-scoped mode. When set, the response carries an `as_launched`
    /// block: the digest this thread persisted at launch (extends chain as
    /// composed, policy facts, effective trust class), rendered as truth, with
    /// each ancestor flagged `changed` where its content digest differs from
    /// the fresh (now) resolution above — the drift the caveat used to only
    /// warn about.
    #[serde(default)]
    pub thread_id: Option<String>,
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    let item_ref = CanonicalRef::parse(&req.canonical_ref).map_err(|e| {
        HandlerError::BadRequest(format!(
            "invalid canonical ref '{}': {e}",
            req.canonical_ref
        ))
    })?;

    // The project path names a live directory the item is resolved from, so
    // it is admitted like any other live project path: the operator keeps its
    // own answers, any other key only at a root registered to an owner it
    // speaks for.
    let project_root = match req.project_path.as_deref() {
        Some(requested) => Some(
            ryeos_app::live_project_path::admit_handler_live_path(
                &state,
                &ctx,
                std::path::Path::new(requested),
            )?
            .canonical,
        ),
        None => None,
    };

    let signer_project = match project_root.as_deref() {
        Some(root) => ryeos_app::project_registry::live_logical_project(
            &state,
            &ctx.fingerprint,
            ctx.caller_grant.as_ref(),
            &ctx.scopes,
            root,
        ),
        None => ryeos_engine::contracts::unestablished_project(
            &ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        ),
    };
    let (mut effective, resolution) = state
        .engine
        .with_checked_bundle_generation(|generation| {
            let (mut effective, resolution) =
                generation.effective_item_with_resolution(EffectiveItemRequest {
                    logical_project: signer_project.clone(),
                    item_ref,
                    expected_kind: req.expected_kind,
                    project_root: project_root.clone(),
                    subject_resolution_authority:
                        ryeos_engine::contracts::SubjectResolutionAuthority::for_live_project_root(
                            project_root.as_deref(),
                        ),
                })?;

            // A surface and every view it binds are one coherent read. Keep
            // the verified generation guard around the complete batch instead
            // of reacquiring and re-verifying it for each embedded view.
            if effective.kind == "surface" {
                let failures = crate::surface_views::embed_surface_views_in_generation(
                    generation,
                    project_root.as_deref(),
                    &mut effective.composed_value,
                    &crate::surface_views::view_set_body_is_mapping,
                );
                for (view_ref, reason) in failures {
                    effective.diagnostics.push(EffectiveItemDiagnostic {
                        level: "warn".to_string(),
                        message: format!("view {view_ref} unavailable: {reason}"),
                    });
                }
            }
            Ok((effective, resolution))
        })
        .map_err(map_engine_error)?;
    let authoring_fingerprints = authoring_key_fingerprints(&state.config.app_root);
    let roles = SignerRoles {
        node: state.identity.fingerprint(),
        authoring: &authoring_fingerprints,
    };
    let authorship = authorship_rows(&roles, &resolution);

    // Thread-scoped mode: attach the launch-time digest (truth) alongside the
    // fresh resolution (now), with per-ancestor drift flags.
    let as_launched = req
        .thread_id
        .as_deref()
        .map(|thread_id| as_launched_block(&state, thread_id, &effective));

    // `authorship` alone reports a claimed fingerprint, under its own name.
    withhold_claimed_signers(&roles, &mut effective.provenance);

    let mut body = serde_json::to_value(effective)?;
    if let Value::Object(map) = &mut body {
        map.insert("authorship".to_string(), Value::Array(authorship));
        if let Some(as_launched) = as_launched {
            map.insert("as_launched".to_string(), as_launched);
        }
    }
    Ok(body)
}

/// Who signed each resolved item (root, extends ancestors, referenced
/// items, in that order) and whether it is runtime-authored. Reporting only:
/// trust classes and launch decisions are unchanged.
///
/// `signer_role` is `authoring` when a key pinned with the authoring role
/// signed the item, `node` when this node's identity key did, `other` for any
/// other key (a bundle publisher, the operator signing key, or an unpinned
/// key), and `none` when the item carries no signature. `runtime_authored` is
/// true only for an authoring-key item whose signed bytes carry the daemon's
/// runtime provenance line: the item was written through `runtime.author_item`
/// on behalf of a runtime, not signed by the operator.
fn authorship_rows(roles: &SignerRoles<'_>, resolution: &ResolutionOutput) -> Vec<Value> {
    let rows = std::iter::once(("root", &resolution.root))
        .chain(resolution.ancestors.iter().map(|item| ("ancestor", item)))
        .chain(
            resolution
                .referenced_items
                .iter()
                .map(|item| ("reference", item)),
        );
    rows.map(|(position, item)| authorship_row(roles, position, item))
        .collect()
}

/// The keys whose signatures name a role in `authorship` rows.
struct SignerRoles<'a> {
    node: &'a str,
    /// Every key pinned with the authoring role, active or retired.
    authoring: &'a [String],
}

/// Fingerprints of the authoring-role keys in the node's signer registry. An
/// unreadable registry yields none: the rows are reporting only.
fn authoring_key_fingerprints(app_root: &std::path::Path) -> Vec<String> {
    let Ok(node_key) = ryeos_engine::trust::load_node_verifying_key(app_root) else {
        return Vec::new();
    };
    ryeos_engine::trust::load_signer_records(&ryeos_engine::trust::signers_dir(app_root), &node_key)
        .map(|records| {
            records
                .into_iter()
                .filter(|record| record.role == ryeos_engine::trust::SignerRole::Authoring)
                .map(|record| record.fingerprint)
                .collect()
        })
        .unwrap_or_default()
}

fn authorship_row(roles: &SignerRoles<'_>, position: &str, item: &ResolvedAncestor) -> Value {
    let signer_role = match item.signer_fingerprint.as_deref() {
        None => "none",
        Some(signer) if roles.authoring.iter().any(|f| f == signer) => "authoring",
        Some(signer) if signer == roles.node => "node",
        Some(_) => "other",
    };
    let runtime_authored = signer_role == "authoring"
        && ryeos_engine::identity::authored_provenance::has_runtime_provenance_line(
            &item.raw_content,
        );
    // A fingerprint no pinned key vouches for is only what the item's header
    // claims; it is reported under its own name, never as the signer.
    let unverified = signer_is_claimed(roles, item.signer_fingerprint.as_deref(), item.trust_class);
    let (verified_signer, claimed_signer) = if unverified {
        (None, item.signer_fingerprint.as_deref())
    } else {
        (item.signer_fingerprint.as_deref(), None)
    };
    json!({
        "position": position,
        "resolved_ref": item.resolved_ref,
        "signer_fingerprint": verified_signer,
        "claimed_signer_fingerprint": claimed_signer,
        "signer_role": signer_role,
        "runtime_authored": runtime_authored,
    })
}

/// Whether `signer` is only what an item's header claims: no pinned key, the
/// node's or an authoring one included, vouches for it.
fn signer_is_claimed(roles: &SignerRoles<'_>, signer: Option<&str>, class: TrustClass) -> bool {
    signer
        .is_some_and(|signer| signer != roles.node && !roles.authoring.iter().any(|f| f == signer))
        && matches!(class, TrustClass::UntrustedProject | TrustClass::Unsigned)
}

/// Remove every claimed fingerprint from the provenance nodes, so none is
/// shown as an item's signer.
fn withhold_claimed_signers(roles: &SignerRoles<'_>, provenance: &mut ResolutionProvenance) {
    let nodes = std::iter::once(&mut provenance.root)
        .chain(provenance.ancestors.iter_mut())
        .chain(provenance.referenced_items.iter_mut());
    for node in nodes {
        if signer_is_claimed(roles, node.signer_fingerprint.as_deref(), node.trust_class) {
            node.signer_fingerprint = None;
        }
    }
}

/// Build the `as_launched` block for a thread: the persisted launch digest
/// rendered as truth, each node flagged `changed` where its content digest
/// differs from the freshly-resolved `effective` (the drift comparison). When
/// no digest event was recorded (or it cannot be read) the block is
/// `{ present: false, reason }` so the view degrades honestly rather than
/// silently showing the fresh resolution as if it were the launched one.
fn as_launched_block(state: &AppState, thread_id: &str, effective: &EffectiveItem) -> Value {
    let digest = match read_launch_digest(state, thread_id) {
        Ok(Some(digest)) => digest,
        Ok(None) => {
            return json!({
                "present": false,
                "reason": "no as-launched resolution digest recorded for this thread",
            });
        }
        Err(e) => return json!({ "present": false, "reason": format!("{e:#}") }),
    };

    // Current (freshly-resolved) content digests by resolved ref, to localize
    // drift against the launched chain.
    let mut current: HashMap<&str, &str> = HashMap::new();
    current.insert(
        effective.provenance.root.resolved_ref.as_str(),
        effective.provenance.root.raw_content_digest.as_str(),
    );
    for anc in &effective.provenance.ancestors {
        current.insert(anc.resolved_ref.as_str(), anc.raw_content_digest.as_str());
    }

    let (root_json, root_changed) = digest_node_json(&digest.root, &current);
    let mut drift = root_changed;
    let ancestors: Vec<Value> = digest
        .ancestors
        .iter()
        .map(|node| {
            let (node_json, changed) = digest_node_json(node, &current);
            drift |= changed;
            node_json
        })
        .collect();

    json!({
        "present": true,
        "root": root_json,
        "ancestors": ancestors,
        "effective_trust_class": digest.effective_trust_class,
        "policy_facts": digest.policy_facts,
        "drift": drift,
    })
}

/// A launched digest node as a render row plus whether it drifted: `changed`
/// is true when the fresh resolution no longer carries this ref at the launched
/// content digest (edited, republished, or dropped from the chain).
fn digest_node_json(node: &ResolutionDigestNode, current: &HashMap<&str, &str>) -> (Value, bool) {
    let changed =
        current.get(node.resolved_ref.as_str()).copied() != Some(node.raw_content_digest.as_str());
    (
        json!({
            "requested_id": node.requested_id,
            "resolved_ref": node.resolved_ref,
            "source_space": node.source_space,
            "trust_class": node.trust_class,
            "raw_content_digest": node.raw_content_digest,
            "changed": changed,
        }),
        changed,
    )
}

/// Read the thread's persisted `as_launched_resolution` digest from the braid.
/// The digest is emitted once, at launch, so it sits near the head of the
/// thread's events; the first page is enough to find it.
fn read_launch_digest(
    state: &AppState,
    thread_id: &str,
) -> Result<Option<AsLaunchedResolutionDigest>> {
    let replay = state.events.replay(&EventReplayParams {
        chain_root_id: None,
        thread_id: Some(thread_id.to_string()),
        after_chain_seq: None,
        limit: 500,
        event_types: None,
        byte_budget: state.events.shared_replay_budget()?,
    })?;
    let launch_type = RuntimeEventType::AsLaunchedResolution.as_str();
    for record in replay.events {
        if record.event_type == launch_type {
            return Ok(Some(serde_json::from_value(record.payload)?));
        }
    }
    Ok(None)
}

/// The structured 422 for a contract violation. `code` is `contract_violation`
/// for a composed value and `source_contract_violation` for a source value,
/// which also names the layer the item was read from.
fn contract_violation_error(
    code: &str,
    canonical_ref: &str,
    layer: Option<&str>,
    report: &ryeos_engine::contracts::InstanceValidationReport,
) -> HandlerError {
    let error_count = report.errors.len();
    let warn_count = report.warnings.len();
    let error_suffix = if error_count == 1 { "" } else { "s" };
    let warning_suffix = if warn_count == 1 { "" } else { "s" };
    let layer_text = layer
        .map(|layer| format!(" in the {layer} layer"))
        .unwrap_or_default();
    let summary = format!(
        "{code}: `{canonical_ref}`{layer_text} ({error_count} error{error_suffix}, {warn_count} warning{warning_suffix})",
    );

    let violations_to_json = |violations: &[ryeos_engine::contracts::InstanceViolation]| {
        violations
            .iter()
            .map(|v| {
                serde_json::json!({
                    "path": v.path,
                    "code": v.code.to_string(),
                    "expected": v.expected,
                    "found": v.found,
                })
            })
            .collect::<Vec<_>>()
    };

    let mut body = serde_json::json!({
        "error": summary,
        "error_code": code,
        "details": {
            "errors": violations_to_json(&report.errors),
            "warnings": violations_to_json(&report.warnings),
        }
    });
    if let Some(layer) = layer {
        body["layer"] = Value::String(layer.to_owned());
    }

    HandlerError::Structured {
        code: code.into(),
        status: axum::http::StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
        body,
    }
}

/// Map typed engine errors to HTTP-appropriate handler errors with
/// stable error codes. Renderers can branch on these instead of
/// parsing error messages.
fn map_engine_error(e: EngineError) -> HandlerError {
    // An item a signer's standing refuses answers its own code and status
    // and its own wording, as it does on a launch.
    let mut inner = &e;
    while let EngineError::Shared(next) = inner {
        inner = next.as_ref();
    }
    if let EngineError::Trust(trust) = inner
        && trust.is_signer_standing()
    {
        return HandlerError::Structured {
            code: trust.code().to_owned(),
            status: trust.signer_standing_status(),
            body: serde_json::json!({ "code": trust.code(), "error": trust.to_string() }),
        };
    }
    match &e {
        EngineError::EffectiveItemNotFound { canonical_ref: _ } => HandlerError::NotFound,
        EngineError::EffectiveItemWrongKind {
            expected,
            found,
            canonical_ref,
        } => typed_refusal(
            "wrong_kind",
            400,
            format!("wrong_kind: expected `{expected}`, got `{found}` for `{canonical_ref}`"),
        ),
        EngineError::EffectiveItemUntrusted {
            canonical_ref,
            fingerprint,
        } => typed_refusal(
            "untrusted",
            403,
            format!("untrusted: `{canonical_ref}` (fingerprint: {fingerprint})"),
        ),
        EngineError::EffectiveItemCompositionFailed { reason, .. } => typed_refusal(
            "composition_failed",
            400,
            format!("composition_failed: {reason}"),
        ),
        EngineError::EffectiveItemParseFailed { reason, .. } => {
            typed_refusal("parse_failed", 400, format!("parse_failed: {reason}"))
        }
        EngineError::ComposedValueContractViolation {
            canonical_ref,
            report,
        } => contract_violation_error("contract_violation", canonical_ref, None, report),
        EngineError::SourceValueContractViolation {
            canonical_ref,
            layer,
            report,
        } => contract_violation_error(
            "source_contract_violation",
            canonical_ref,
            Some(layer.as_str()),
            report,
        ),
        _ => HandlerError::Internal(e.to_string()),
    }
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:items/effective",
    endpoint: "items.effective",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};

#[cfg(test)]
mod tests {
    #[test]
    fn an_item_a_signers_standing_refuses_answers_its_code_status_and_wording() {
        for refusal in ryeos_engine::trust::TrustError::signer_standing_samples() {
            let (code, status, wording) = (
                refusal.code(),
                refusal.signer_standing_status(),
                refusal.to_string(),
            );
            let shared = EngineError::Shared(std::sync::Arc::new(EngineError::Trust(refusal)));
            match map_engine_error(shared) {
                super::HandlerError::Structured {
                    code: got,
                    status: got_status,
                    body,
                } => {
                    assert_eq!(got, code);
                    assert_eq!(got_status, status);
                    assert_eq!(body["error"], wording);
                }
                _ => panic!("{code} did not answer a structured refusal"),
            }
        }
    }

    use ryeos_engine::contracts::{
        InstanceValidationReport, InstanceViolation, InstanceViolationCode, ItemSourceRoot,
    };
    use ryeos_engine::error::EngineError;

    use ryeos_engine::resolution::{
        ResolutionDigestNode, ResolutionProvenance, ResolutionProvenanceNode, ResolutionStepName,
        ResolvedAncestor, TrustClass,
    };

    use super::{
        SignerRoles, authorship_row, digest_node_json, map_engine_error, withhold_claimed_signers,
    };
    use std::collections::HashMap;

    fn node(resolved_ref: &str, digest: &str) -> ResolutionDigestNode {
        ResolutionDigestNode {
            requested_id: resolved_ref.to_string(),
            resolved_ref: resolved_ref.to_string(),
            source_space: ryeos_engine::contracts::ItemSpace::Bundle,
            source_root: ItemSourceRoot::Bundle {
                name: "fixture".to_string(),
            },
            trust_class: TrustClass::TrustedBundle,
            signer_fingerprint: Some("fixture-signer".to_string()),
            raw_content_digest: digest.to_string(),
        }
    }

    fn project_item(signer: Option<&str>, raw_content: &str) -> ResolvedAncestor {
        ResolvedAncestor {
            requested_id: "knowledge:notes/x".to_string(),
            resolved_ref: "knowledge:notes/x".to_string(),
            source_path: std::path::PathBuf::from("/p/.ryeos/knowledge/notes/x.md"),
            source_space: ryeos_engine::contracts::ItemSpace::Project,
            source_root: ItemSourceRoot::Project,
            trust_class: TrustClass::TrustedProject,
            signer_fingerprint: signer.map(str::to_string),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: raw_content.to_string(),
            source_content_digest: "s".to_string(),
            raw_content_digest: "r".to_string(),
        }
    }

    const AUTHORED_BODY: &str = "Body.\n\n<!-- ryeos:authored: {\"authored_by\":\"runtime\",\"content_digest\":\"ab\"} -->\n";

    fn roles(authoring: &[String]) -> SignerRoles<'_> {
        SignerRoles {
            node: "node-fp",
            authoring,
        }
    }

    #[test]
    fn authoring_signed_item_with_provenance_is_runtime_authored() {
        let authoring = ["authoring-fp".to_string()];
        let row = authorship_row(
            &roles(&authoring),
            "root",
            &project_item(Some("authoring-fp"), AUTHORED_BODY),
        );
        assert_eq!(row["signer_role"], "authoring");
        assert_eq!(row["runtime_authored"], true);
        assert_eq!(row["signer_fingerprint"], "authoring-fp");
    }

    #[test]
    fn operator_signed_item_is_not_runtime_authored_even_with_the_line() {
        let authoring = ["authoring-fp".to_string()];
        let row = authorship_row(
            &roles(&authoring),
            "root",
            &project_item(Some("op-fp"), AUTHORED_BODY),
        );
        assert_eq!(row["signer_role"], "other");
        assert_eq!(row["runtime_authored"], false);
    }

    #[test]
    fn node_signed_item_is_not_runtime_authored_even_with_the_line() {
        let authoring = ["authoring-fp".to_string()];
        let row = authorship_row(
            &roles(&authoring),
            "root",
            &project_item(Some("node-fp"), AUTHORED_BODY),
        );
        assert_eq!(row["signer_role"], "node");
        assert_eq!(row["runtime_authored"], false);
    }

    #[test]
    fn authoring_signed_item_without_provenance_is_not_runtime_authored() {
        let authoring = ["authoring-fp".to_string()];
        let row = authorship_row(
            &roles(&authoring),
            "root",
            &project_item(Some("authoring-fp"), "Body.\n"),
        );
        assert_eq!(row["signer_role"], "authoring");
        assert_eq!(row["runtime_authored"], false);
        let unsigned = authorship_row(
            &roles(&authoring),
            "root",
            &project_item(None, AUTHORED_BODY),
        );
        assert_eq!(unsigned["signer_role"], "none");
        assert_eq!(unsigned["runtime_authored"], false);
    }

    #[test]
    fn untrusted_project_header_fingerprint_is_a_claim_not_the_signer() {
        let authoring = ["authoring-fp".to_string()];
        let mut item = project_item(Some("other"), "Body.\n");
        item.trust_class = TrustClass::UntrustedProject;
        let row = authorship_row(&roles(&authoring), "root", &item);
        assert!(row["signer_fingerprint"].is_null());
        assert_eq!(row["claimed_signer_fingerprint"], "other");
        assert_eq!(row["signer_role"], "other");
    }

    #[test]
    fn unsigned_project_item_has_neither_signer_nor_claim() {
        let authoring = ["authoring-fp".to_string()];
        let mut item = project_item(None, "Body.\n");
        item.trust_class = TrustClass::Unsigned;
        let row = authorship_row(&roles(&authoring), "root", &item);
        assert!(row["signer_fingerprint"].is_null());
        assert!(row["claimed_signer_fingerprint"].is_null());
        assert_eq!(row["signer_role"], "none");
    }

    #[test]
    fn trusted_project_item_reports_its_signer_and_no_claim() {
        let authoring = ["authoring-fp".to_string()];
        let row = authorship_row(
            &roles(&authoring),
            "root",
            &project_item(Some("op-fp"), "Body.\n"),
        );
        assert_eq!(row["signer_fingerprint"], "op-fp");
        assert!(row["claimed_signer_fingerprint"].is_null());
    }

    #[test]
    fn provenance_shows_no_claimed_fingerprint_as_a_signer() {
        let authoring = ["authoring-fp".to_string()];
        let node = |signer: &str, class| {
            let mut item = project_item(Some(signer), "Body.\n");
            item.trust_class = class;
            ResolutionProvenanceNode::from(&item)
        };
        let mut provenance = ResolutionProvenance {
            root: node("claimed", TrustClass::UntrustedProject),
            ancestors: vec![node("op-fp", TrustClass::TrustedProject)],
            references: Vec::new(),
            referenced_items: vec![
                node("claimed", TrustClass::UntrustedProject),
                node("authoring-fp", TrustClass::UntrustedProject),
            ],
        };
        withhold_claimed_signers(&roles(&authoring), &mut provenance);
        assert_eq!(provenance.root.signer_fingerprint, None);
        assert_eq!(
            provenance.ancestors[0].signer_fingerprint.as_deref(),
            Some("op-fp")
        );
        assert_eq!(provenance.referenced_items[0].signer_fingerprint, None);
        assert_eq!(
            provenance.referenced_items[1].signer_fingerprint.as_deref(),
            Some("authoring-fp")
        );
    }

    #[test]
    fn digest_node_drift_flags_edited_and_dropped_ancestors() {
        let mut current: HashMap<&str, &str> = HashMap::new();
        current.insert("directive:base", "same");
        current.insert("directive:mid", "edited-now");

        // Unchanged: fresh digest matches the launched one.
        let (row, changed) = digest_node_json(&node("directive:base", "same"), &current);
        assert!(!changed);
        assert_eq!(row["changed"], false);
        assert_eq!(row["raw_content_digest"], "same");

        // Edited/republished: fresh digest differs.
        let (_, changed) = digest_node_json(&node("directive:mid", "old"), &current);
        assert!(changed);

        // Dropped from the chain entirely: absent from the fresh resolution.
        let (_, changed) = digest_node_json(&node("directive:gone", "old"), &current);
        assert!(changed);
    }

    fn violation(
        path: &str,
        code: InstanceViolationCode,
        expected: &str,
        found: &str,
    ) -> InstanceViolation {
        InstanceViolation {
            path: path.to_string(),
            code,
            expected: expected.to_string(),
            found: found.to_string(),
        }
    }

    #[test]
    fn source_contract_violation_maps_to_its_own_code_and_names_item_layer_and_field() {
        let report = InstanceValidationReport {
            errors: vec![violation(
                "owner",
                InstanceViolationCode::MissingRequiredField,
                "string",
                "absent",
            )],
            warnings: vec![],
        };
        let err = EngineError::SourceValueContractViolation {
            canonical_ref: "node:child".into(),
            layer: "project".into(),
            report,
        };
        match map_engine_error(err) {
            crate::handler_error::HandlerError::Structured { code, body, .. } => {
                assert_eq!(code, "source_contract_violation");
                assert_eq!(body["error_code"], "source_contract_violation");
                assert_eq!(body["layer"], "project");
                let text = body["error"].as_str().unwrap();
                assert!(
                    text.contains("node:child") && text.contains("project layer"),
                    "{text}"
                );
                assert_eq!(body["details"]["errors"][0]["path"], "owner");
            }
            other => panic!("expected Structured, got {other:?}"),
        }
    }

    #[test]
    fn contract_violation_maps_to_structured_error() {
        let report = InstanceValidationReport {
            errors: vec![
                violation(
                    "launch.mode",
                    InstanceViolationCode::EnumMismatch,
                    "one of [\"managed\", \"edge\"]",
                    "\"local\"",
                ),
                violation(
                    "name",
                    InstanceViolationCode::TypeMismatch,
                    "string",
                    "null",
                ),
            ],
            warnings: vec![violation(
                "affordances",
                InstanceViolationCode::UnexpectedField,
                "no field",
                "present",
            )],
        };

        let err = EngineError::ComposedValueContractViolation {
            canonical_ref: "surface:ryeos/ui/base".into(),
            report,
        };

        let he = map_engine_error(err);

        match he {
            crate::handler_error::HandlerError::Structured { code, body, .. } => {
                assert_eq!(code, "contract_violation");
                assert_eq!(body["error_code"], "contract_violation");
                assert!(
                    body["error"]
                        .as_str()
                        .unwrap()
                        .contains("surface:ryeos/ui/base")
                );
                assert!(body["error"].as_str().unwrap().contains("2 errors"));
                assert!(body["error"].as_str().unwrap().contains("1 warning"));

                let errors = body["details"]["errors"].as_array().unwrap();
                assert_eq!(errors.len(), 2);
                assert_eq!(errors[0]["path"], "launch.mode");
                assert_eq!(errors[0]["code"], "enum_mismatch");
                assert_eq!(errors[0]["expected"], "one of [\"managed\", \"edge\"]");
                assert_eq!(errors[0]["found"], "\"local\"");
                assert_eq!(errors[1]["path"], "name");
                assert_eq!(errors[1]["code"], "type_mismatch");

                let warnings = body["details"]["warnings"].as_array().unwrap();
                assert_eq!(warnings.len(), 1);
                assert_eq!(warnings[0]["path"], "affordances");
                assert_eq!(warnings[0]["code"], "unexpected_field");
            }
            other => panic!("expected Structured, got {other:?}"),
        }
    }

    #[test]
    fn contract_violation_with_single_error_uses_singular() {
        let report = InstanceValidationReport {
            errors: vec![violation(
                "name",
                InstanceViolationCode::TypeMismatch,
                "string",
                "null",
            )],
            warnings: vec![],
        };

        let err = EngineError::ComposedValueContractViolation {
            canonical_ref: "tool:my/tool".into(),
            report,
        };

        let he = map_engine_error(err);
        match he {
            crate::handler_error::HandlerError::Structured { body, .. } => {
                let msg = body["error"].as_str().unwrap();
                // Singular: "1 error", not "1 errors"
                assert!(
                    msg.contains("1 error"),
                    "message should use singular: {msg}"
                );
                assert!(
                    msg.contains("0 warnings"),
                    "message should use plural for 0: {msg}"
                );
            }
            other => panic!("expected Structured, got {other:?}"),
        }
    }

    #[test]
    fn contract_violation_empty_report() {
        let report = InstanceValidationReport {
            errors: vec![],
            warnings: vec![],
        };

        let err = EngineError::ComposedValueContractViolation {
            canonical_ref: "directive:test/x".into(),
            report,
        };

        let he = map_engine_error(err);
        match he {
            crate::handler_error::HandlerError::Structured { body, .. } => {
                let errors = body["details"]["errors"].as_array().unwrap();
                let warnings = body["details"]["warnings"].as_array().unwrap();
                assert!(errors.is_empty());
                assert!(warnings.is_empty());
            }
            other => panic!("expected Structured, got {other:?}"),
        }
    }
}
