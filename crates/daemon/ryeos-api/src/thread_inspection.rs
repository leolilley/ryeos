//! The inspection read of one thread: the thread row checked against its
//! signed subject, its result, artifacts, signed facets, recent events, usage,
//! execution posture and launch facts, with an explicit coverage row for each
//! part that is not signed testimony.
//!
//! `threads/get` answers it when the request asks for `include: [inspect]`.
//! The caller is judged once, by the service gate's owner filter, and a call
//! that arrived from another site reads nothing. This module judges no second
//! time: it loads the signed subject unjudged and compares the displayed row
//! with it.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde_json::Value;

use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_app::state_store::AuthoritativeThreadSubject;
use ryeos_engine::contracts::ProjectContext;

/// The signed read budgets of thread inspection.
pub fn inspection_policy(
    state: &AppState,
) -> Result<&ryeos_node_runtime::node_policy::sections::ui_inspection::UiInspectionPolicy> {
    state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::ui_inspection::UiInspectionPolicy>()
}

fn completed_signed_facets(
    facets: BTreeMap<String, String>,
    exhausted: bool,
) -> Option<BTreeMap<String, String>> {
    exhausted.then_some(facets)
}

pub fn fold_inspection_facet_event(
    facets: &mut BTreeMap<String, String>,
    event_type: &str,
    durability: ryeos_state::objects::EventDurability,
    payload: &Value,
) -> bool {
    if event_type != ryeos_state::event_types::THREAD_FACET_SET
        || !durability.is_projection_indexed()
    {
        return true;
    }
    fold_signed_facet(facets, payload).is_ok()
}

/// Only a fully exhausted fixed-anchor history proves the facet map, including
/// an empty map. The signed reader returns newest-first events.
pub fn read_signed_inspection_facets(
    state: &AppState,
    signed: &AuthoritativeThreadSubject,
) -> Result<Option<BTreeMap<String, String>>> {
    let Some(anchor) = state
        .state_store
        .capture_thread_event_read_anchor(&signed.chain_root_id, &signed.thread_id)?
    else {
        return Ok(None);
    };
    let budgets = inspection_policy(state)?;
    let mut progress = None;
    let mut facets = BTreeMap::new();
    for _ in 0..budgets.max_facet_pages_per_thread {
        let page = state.state_store.read_thread_event_page(
            &anchor,
            progress.as_ref(),
            u64::from(budgets.max_facet_page_events),
            budgets.max_facet_page_bytes,
        )?;
        if page.events.is_empty() && page.progress.is_some() {
            anyhow::bail!("signed thread facet history made no progress");
        }
        for (_, event) in page.events {
            // The projection ignores malformed facet payloads. Preserve
            // independently verified thread facts, but do not claim a
            // complete facet map when signed testimony cannot be folded.
            if !fold_inspection_facet_event(
                &mut facets,
                &event.event_type,
                event.durability,
                &event.payload,
            ) {
                return Ok(None);
            }
        }
        match page.progress {
            Some(next) => progress = Some(next),
            None => return Ok(completed_signed_facets(facets, true)),
        }
    }
    Ok(completed_signed_facets(facets, false))
}

/// Fold one signed facet event into `facets`: the first (newest) value of a
/// key wins, and a payload without a key and a string value is refused.
pub fn fold_signed_facet(facets: &mut BTreeMap<String, String>, payload: &Value) -> Result<()> {
    let key = payload
        .get("key")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
        .ok_or_else(|| anyhow::anyhow!("signed thread facet event has invalid key"))?;
    let value = payload
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("signed thread facet event has invalid value"))?;
    facets
        .entry(key.to_string())
        .or_insert_with(|| value.to_string());
    Ok(())
}

/// The inspection of `signed`'s thread, as the `inspect` object of a
/// `threads/get` answer. `event_limit` is clamped to the node policy's
/// `max_event_limit`. A displayed row that differs from the signed subject
/// is `NotFound`, as for a thread that does not exist.
pub fn inspect(
    state: &AppState,
    signed: &AuthoritativeThreadSubject,
    event_limit: usize,
) -> Result<Value> {
    let Some(mut thread) = state.threads.get_thread_view(&signed.thread_id)? else {
        return Err(HandlerError::NotFound.into());
    };
    let displayed = &thread.thread;
    if displayed.thread_id != signed.thread_id
        || displayed.chain_root_id != signed.chain_root_id
        || displayed.kind != signed.kind
        || displayed.item_ref != signed.item_ref
        || displayed.executor_ref != signed.executor_ref
        || displayed.launch_mode != signed.launch_mode
        || displayed.current_site_id != signed.current_site_id
        || displayed.origin_site_id != signed.origin_site_id
        || displayed.upstream_thread_id != signed.upstream_thread_id
        || displayed.project_root.as_deref().map(Path::new) != signed.project_root.as_deref()
        || displayed.created_at != signed.created_at
        || displayed.updated_at != signed.updated_at
        || displayed.started_at != signed.started_at
        || displayed.finished_at != signed.finished_at
        || displayed.status != signed.status.as_str()
        || displayed.admitted_launch_capsule_hash != signed.admitted_launch_capsule_hash
        || displayed.result_project_snapshot_hash != signed.result_project_snapshot_hash
        || displayed.result_workspace_output_capture_hash
            != signed.result_workspace_output_capture_hash
        || displayed.requested_by != signed.requested_by
        || displayed.project_authority.as_ref() != Some(&signed.project_authority)
    {
        return Err(HandlerError::NotFound.into());
    }
    // The live waiter and projection fallback are not signed follow evidence.
    // Do not let the serialized ThreadView bypass the explicit omission below.
    thread.follow = None;
    // The successor is projected from continuation history. Until this read
    // authenticates that edge, do not expose it as verified inspection data.
    thread.thread.successor_thread_id = None;
    // Runtime, lifecycle metadata, project display and staged-input depth are
    // operational projections. Do not launder them through the verified
    // thread object; separately named operational fields retain their own
    // coverage and must not be interpreted as signed execution testimony.
    thread.thread.runtime = Default::default();
    thread.thread.lifecycle_authority = None;
    thread.project = None;
    thread.pending = 0;

    let result = state.state_store.get_thread_result_authoritative(
        &signed.chain_root_id,
        &signed.thread_id,
        signed.status.as_str(),
    )?;
    let outcome_coverage = outcome_coverage(signed.status, result.is_some());
    let artifacts = state.threads.list_thread_artifacts(&signed.thread_id)?;
    // These collections have only projection/operational readers in this
    // service. An empty list is not proof of absence; publish explicit
    // coverage until each has a signed positive/exhaustive read contract.
    let children = Vec::<Value>::new();
    let signed_facets = read_signed_inspection_facets(state, signed)?;
    let facets_map = signed_facets.clone().unwrap_or_default();
    let event_page = state.state_store.recent_thread_events(
        &signed.chain_root_id,
        &signed.thread_id,
        None,
        event_limit.clamp(1, inspection_policy(state)?.max_event_limit as usize),
        2 * 1024 * 1024,
    )?;
    let events = state
        .state_store
        .authenticate_execution_event_candidates(&signed.chain_root_id, &event_page.events)?;

    // Chain-wide totals come from the settled-usage projection, not from signed
    // testimony, so the section carries its own coverage row saying so.
    let usage = chain_usage_rows(
        &state
            .state_store
            .chain_usage_totals(&signed.chain_root_id)?,
    );

    // Staged operator-input depth (05c.1): lets the input area show an "N staged"
    // chip without a separate service call.
    let pending = state.live_input.pending_len(&signed.thread_id);

    // Durable execution posture (05b.v2): preserve an explicit coverage result;
    // an absent, unreadable, or corrupt audit record is not a successful empty
    // projection.
    let thread_meta = read_thread_meta(state, &signed.thread_id, &signed.item_ref);
    let execution = execution_meta_rows(thread_meta.value(), &thread.thread.executor_ref);
    let execution_coverage = thread_meta.coverage();

    // The realization the launch recorded, read through the same verified
    // capsule path the comparison uses. Nothing here is recomputed.
    let launch_facts = launch_facts_rows(
        state
            .state_store
            .admitted_execution_comparison_evidence(&signed.thread_id)
            .map(|found| {
                found.map(|evidence| {
                    (
                        evidence.execution_realization_hash,
                        evidence.execution_realization.properties,
                    )
                })
            }),
    );

    // No signed follow-state fold exists here. The empty value is paired with
    // explicit unavailable coverage, not a claim that no follow fact exists.
    let follow = Value::Array(Vec::new());
    let evidence_coverage = [
        ("children", "signed_child_collection_not_proven"),
        ("follow", "signed_follow_state_not_available"),
        ("successor", "signed_continuation_edge_not_available"),
        ("runtime", "operational_projection_not_in_signed_inspection"),
        (
            "project_summary",
            "display_projection_not_in_signed_inspection",
        ),
    ]
    .map(|(subject, reason)| {
        serde_json::json!({
            "subject": subject,
            "state": "unavailable",
            "reason": reason,
        })
    });
    let mut evidence_coverage = evidence_coverage.to_vec();
    evidence_coverage.push(serde_json::json!({
        "subject": "usage",
        "state": "observed",
        "reason": "settled_usage_projection_not_signed_testimony",
    }));
    evidence_coverage.push(match signed_facets {
        Some(_) => serde_json::json!({"subject": "facets", "state": "complete"}),
        None => serde_json::json!({
            "subject": "facets",
            "state": "unavailable",
            "reason": "signed_facet_map_not_proven",
        }),
    });

    let mut response = serde_json::json!({
        "schema_version": "ryeos-ui.thread.inspect.v1",
        "thread": thread,
        "result": result,
        "outcome_coverage": outcome_coverage,
        "artifacts": artifacts,
        "children": children,
        "facets": facets_map,
        "events": events,
        "events_truncated": event_page.has_more,
        "usage": usage,
        "pending": pending,
        "execution_meta": execution,
        "execution_coverage": [execution_coverage],
        "launch_facts": launch_facts,
        "follow": follow,
        "evidence_coverage": evidence_coverage,
    });
    if let Some(meta) = thread_meta.into_value() {
        response
            .as_object_mut()
            .expect("inspect response is an object")
            .insert("thread_meta".to_string(), meta);
    }
    Ok(response)
}

/// The launch facts the thread's admitted realization recorded, as one row.
/// `state` is `recorded` (with the realization's properties exactly as
/// stored), `absent` (the thread has no admitted capsule) or `unavailable`
/// (the retained evidence could not be read or verified). A realization that
/// recorded no `isolation_enforced` property, as an external endpoint does,
/// is `recorded` without that key and says so in `reason`; no default is
/// invented for a fact that was not recorded.
fn launch_facts_rows(evidence: anyhow::Result<Option<(String, BTreeMap<String, Value>)>>) -> Value {
    let row = match evidence {
        Ok(Some((realization_hash, properties))) => {
            let mut row = serde_json::json!({
                "state": "recorded",
                "execution_realization_hash": realization_hash,
                "properties": properties,
            });
            if !properties.contains_key("isolation_enforced") {
                row["reason"] = Value::from("isolation_enforced_not_recorded");
            }
            row
        }
        Ok(None) => serde_json::json!({
            "state": "absent",
            "reason": "no_admitted_launch_capsule",
        }),
        Err(_) => serde_json::json!({
            "state": "unavailable",
            "reason": "launch_evidence_unreadable",
        }),
    };
    Value::Array(vec![row])
}

/// Label/value rows for a chain's settled usage totals, in the same row shape
/// as the execution posture rows so one section projection renders them.
fn chain_usage_rows(totals: &ryeos_state::queries::ThreadUsageTotals) -> Value {
    let row = |label: &str, value: String| serde_json::json!({"label": label, "value": value});
    Value::Array(vec![
        row("input tokens", totals.input_tokens.to_string()),
        row("output tokens", totals.output_tokens.to_string()),
        row("spend (USD)", format!("{:.4}", totals.spend_usd)),
        row("completed turns", totals.completed_turns.to_string()),
        row("threads with usage", totals.thread_count.to_string()),
    ])
}

/// The result owner returns None only when the authenticated snapshot contains
/// no result, error, or outcome code. Never infer success from terminal status.
fn outcome_coverage(status: ryeos_state::objects::ThreadStatus, has_result: bool) -> Value {
    let (state, reason) = if has_result {
        ("available", "signed_outcome_fields_retained")
    } else if status.is_terminal() {
        ("absent", "terminal_snapshot_declares_no_outcome_fields")
    } else {
        ("pending", "nonterminal_snapshot_has_no_outcome_fields_yet")
    };
    serde_json::json!({"state": state, "reason": reason, "thread_status": status.as_str()})
}

#[derive(Debug)]
enum ThreadMetaRead {
    Available(Value),
    Unavailable(&'static str),
}

impl ThreadMetaRead {
    fn value(&self) -> Option<&Value> {
        match self {
            Self::Available(value) => Some(value),
            Self::Unavailable(_) => None,
        }
    }

    fn into_value(self) -> Option<Value> {
        match self {
            Self::Available(value) => Some(value),
            Self::Unavailable(_) => None,
        }
    }

    fn coverage(&self) -> Value {
        match self {
            Self::Available(_) => {
                serde_json::json!({"state":"available","reason":"audit_record_retained"})
            }
            Self::Unavailable(reason) => {
                serde_json::json!({"state":"unavailable","reason":reason})
            }
        }
    }
}

/// Read the thread's signed `thread.json` audit record while retaining why its
/// durable posture cannot be projected.
fn read_thread_meta(state: &AppState, thread_id: &str, item_ref: &str) -> ThreadMetaRead {
    let meta = match state.state_store.get_launch_metadata(thread_id) {
        Ok(Some(meta)) => meta,
        Ok(None) => return ThreadMetaRead::Unavailable("launch_metadata_absent"),
        Err(_) => return ThreadMetaRead::Unavailable("launch_metadata_unreadable"),
    };
    let Some(ctx) = meta.resume_context.as_ref() else {
        return ThreadMetaRead::Unavailable("resume_context_absent");
    };
    let project_root = match &ctx.project_context {
        ProjectContext::LocalPath { path } => path,
        _ => return ThreadMetaRead::Unavailable("project_context_not_local"),
    };
    let path = project_root
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join("threads")
        .join(thread_id)
        .join("thread.json");
    let signed = match std::fs::read_to_string(&path) {
        Ok(signed) => signed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ThreadMetaRead::Unavailable("audit_record_missing");
        }
        Err(_) => return ThreadMetaRead::Unavailable("audit_record_unreadable"),
    };
    match verify_thread_meta_document(&signed, &state.identity) {
        Ok(value) if audit_record_matches_subject(&value, thread_id, item_ref) => {
            ThreadMetaRead::Available(value)
        }
        Ok(_) => ThreadMetaRead::Unavailable("audit_record_subject_mismatch"),
        Err(reason) => ThreadMetaRead::Unavailable(reason),
    }
}

fn audit_record_matches_subject(value: &Value, thread_id: &str, item_ref: &str) -> bool {
    value.get("thread_id").and_then(Value::as_str) == Some(thread_id)
        && value.get("item_ref").and_then(Value::as_str) == Some(item_ref)
}

/// Verify the exact node-signed audit document before its body contributes
/// execution posture. Merely parsing the body would let a tampered or
/// predecessor-node record masquerade as current durable evidence.
fn verify_thread_meta_document(
    signed: &str,
    identity: &ryeos_node_runtime::identity::NodeIdentity,
) -> std::result::Result<Value, &'static str> {
    let (body, header) =
        lillux::signature::strip_canonical_signature_with_envelope(signed, "#", None, false)
            .map_err(|_| "audit_record_signature_invalid")?;
    let header = header.ok_or("audit_record_signature_missing")?;
    if header.signer_fingerprint != identity.fingerprint()
        || lillux::sha256_hex(body.as_bytes()) != header.content_hash
    {
        return Err("audit_record_signature_invalid");
    }
    lillux::signature::envelope::verify_field(
        identity.verifying_key(),
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        &header.content_hash,
        &header.signer_fingerprint,
        &header.signature_b64,
    )
    .map_err(|_| "audit_record_signature_invalid")?;
    serde_json::from_str::<Value>(&body).map_err(|_| "audit_record_corrupt")
}

/// Build the Execution section's labeled-metric rows (the same `{label, value}`
/// shape the Usage section projects) from durable data: the `thread.json` audit
/// record for caps/limits/trust/model, and the executor reference already
/// compared with the signed thread subject for runtime identity. Rows with no
/// value are dropped, so a thread with no audit record yields just the runtime
/// row (or nothing).
fn execution_meta_rows(thread_meta: Option<&Value>, executor_ref: &str) -> Value {
    fn row(label: &str, value: String) -> Option<Value> {
        (!value.is_empty()).then(|| serde_json::json!({ "label": label, "value": value }))
    }

    let mut rows: Vec<Value> = Vec::new();
    if let Some(meta) = thread_meta {
        if let Some(caps) = meta.get("capabilities").and_then(|v| v.as_array()) {
            rows.extend(row("capabilities minted", caps.len().to_string()));
        }
        if let Some(limits) = meta.get("limits").filter(|v| !v.is_null()) {
            rows.extend(row("limits", compact_limits(limits)));
        }
        if let Some(trust) = meta.get("effective_trust_class").and_then(|v| v.as_str()) {
            rows.extend(row("trust class", trust.to_string()));
        }
        if let Some(model) = meta.get("model").and_then(|v| v.as_str()) {
            rows.extend(row("model", model.to_string()));
        }
    }
    // The caller compared this executor reference with the signed subject
    // before invoking this formatter; it remains available without thread.json.
    rows.extend(row("runtime", executor_ref.to_string()));

    Value::Array(rows)
}

/// Build the Follow section's labeled-metric rows (`{label, value}`, the shape
/// the Usage / Execution sections project) from a thread's follow-lineage fact.
/// `None` (a non-follow thread) yields an empty array, so the detail lens's
/// Follow section reads empty rather than dumping the `thread.follow` object.
/// Absent optional fields (e.g. `child_terminal_status` while the child still
/// runs, or the child identities on a durably-recognized successor) drop their
/// row rather than showing a blank.
#[cfg(test)]
fn follow_rows(follow: Option<&ryeos_app::thread_lifecycle::FollowFact>) -> Value {
    fn row(label: &str, value: Option<String>) -> Option<Value> {
        value
            .filter(|v| !v.is_empty())
            .map(|value| serde_json::json!({ "label": label, "value": value }))
    }

    let mut rows: Vec<Value> = Vec::new();
    if let Some(f) = follow {
        // `state` (display_state) heads the section: the operator-legible
        // "suspended" / "resumed" the row tones off, distinct from the raw role.
        rows.extend(row("state", Some(f.display_state.to_string())));
        rows.extend(row("phase", f.phase.clone()));
        rows.extend(row("follow node", f.follow_node.clone()));
        rows.extend(row("child chain", f.child_chain_root_id.clone()));
        rows.extend(row("child thread", f.child_thread_id.clone()));
        rows.extend(row("child status", f.child_terminal_status.clone()));
        rows.extend(row(
            "cohort progress",
            f.cohort
                .as_ref()
                .map(|cohort| format!("{} done / {} expected", cohort.done, cohort.expected)),
        ));
        rows.extend(row(
            "resume successor",
            f.parent_successor_thread_id.clone(),
        ));
    }
    Value::Array(rows)
}

/// Render a HardLimits-shaped limits object as a compact `key=value` line for a
/// single projected row. A non-object (or empty) limits value renders as its
/// compact JSON.
fn compact_limits(limits: &Value) -> String {
    match limits.as_object() {
        Some(map) if !map.is_empty() => map
            .iter()
            .map(|(k, v)| format!("{k}={}", compact_scalar(v)))
            .collect::<Vec<_>>()
            .join(", "),
        _ => limits.to_string(),
    }
}

fn compact_scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
#[path = "thread_inspection_tests.rs"]
mod tests;
