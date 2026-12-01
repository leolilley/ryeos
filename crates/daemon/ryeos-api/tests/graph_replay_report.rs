//! `graph/replay-report` serves the local configured operator alone, checks
//! that before it reads anything, and answers with rows that name only the
//! graph, the node, the counts, the last miss's thread and its record hash.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::registry::build_service_registry;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_app::state_store::{NewArtifactRecord, NewThreadRecord};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_runtime::callback_contract::{
    DispatchResultProjection, RuntimeDispatchEffectClass, RuntimeDispatchEvidence,
    RuntimeDispatchPublication, RuntimeDispatchSource,
};
use ryeos_state::objects::{
    EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
    PinnedTerminalPublication,
};
use serde_json::{Value, json};

const CAP: &str = "ryeos.execute.service.graph/replay-report";
const GRAPH: &str = "graph:test/recorded";
const MEMBER: &str = "fp:1111111111111111111111111111111111111111111111111111111111111111";

fn local_operator(state: &AppState) -> HandlerContext {
    let owner =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap()
            .principal_id();
    HandlerContext::new_with_authority(
        owner,
        vec![CAP.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

async fn report(state: Arc<AppState>, ctx: HandlerContext, params: Value) -> anyhow::Result<Value> {
    build_service_registry()
        .get("graph.replay-report")
        .expect("replay-report service registered")(params, ctx, state)
    .await
}

fn create_graph_run(state: &AppState, thread_id: &str) {
    let hash = "a".repeat(64);
    let base = "b".repeat(64);
    let project_authority = ExecutionProjectAuthority::pinned(
        "d".repeat(64),
        None,
        base.clone(),
        PinnedProjectRealization::Cow {
            terminal_publication: PinnedTerminalPublication::RetainResult,
        },
        EnvironmentAuthority::None,
        Vec::new(),
    )
    .unwrap();
    state
        .state_store
        .create_thread_for_test(&NewThreadRecord {
            thread_id: thread_id.to_owned(),
            chain_root_id: thread_id.to_owned(),
            kind: "graph_run".to_owned(),
            item_ref: GRAPH.to_owned(),
            executor_ref: "native:test".to_owned(),
            backend_kind: None,
            launch_mode: "wait".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: None,
            requested_by: Some(MEMBER.to_owned()),
            project_root: None,
            project_authority,
            base_project_snapshot_hash: Some(base),
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: GRAPH.to_owned(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }),
            owner: None,
        })
        .unwrap();
}

/// A receipt for a recorded `fetch` dispatch that executed and published a
/// new record, in the shape the graph runtime persists.
fn publish_miss_receipt(state: &AppState, thread_id: &str, record: char) {
    let evidence = RuntimeDispatchEvidence {
        source: RuntimeDispatchSource::Executed,
        effect_class: RuntimeDispatchEffectClass::Recorded,
        action_digest: "a".repeat(64),
        effect_identity: None,
        publication: RuntimeDispatchPublication::Inserted,
        record_hash: Some(record.to_string().repeat(64)),
        replayed_from: None,
        result_projection: DispatchResultProjection::DispatchedSubject,
    };
    state
        .state_store
        .publish_artifact(
            thread_id,
            &NewArtifactRecord {
                artifact_type: "graph_node_receipt".to_owned(),
                uri: format!("graph://runs/{thread_id}/node-receipts/1"),
                content_hash: None,
                metadata: Some(json!({
                    "node": "fetch",
                    "step": 1,
                    "definition_ref": GRAPH,
                    "effective_definition_digest": "d".repeat(64),
                    "graph_run_id": thread_id,
                    "node_result_hash": "e".repeat(64),
                    "cache_hit": false,
                    "elapsed_ms": 1,
                    "timestamp": "2026-12-02T00:00:00Z",
                    "error": null,
                    "cost": null,
                    "dispatch": serde_json::to_value(evidence).unwrap(),
                })),
            },
        )
        .unwrap();
}

#[test]
fn the_service_item_names_its_endpoint_and_capability() {
    let service: Value = serde_yaml::from_str(include_str!(
        "../../../../bundles/graph/.ryeos/services/graph/replay-report.yaml"
    ))
    .unwrap();
    assert_eq!(service["endpoint"], "graph.replay-report");
    assert_eq!(service["required_caps"][0], CAP);
    assert_eq!(service["disclosure"], json!({}));
}

#[tokio::test]
async fn a_non_operator_is_refused_before_any_scan() {
    // The empty test engine ships no replay-report config, so a caller that
    // got past the operator check would be refused for the config instead.
    // Every refusal below names the operator check: nothing was read first.
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    let local = local_operator(&state);
    let site = Some(format!("site:{}", "b".repeat(64)));
    for (fingerprint, verified, class, origin) in [
        (
            local.fingerprint.clone(),
            true,
            AuthorizedKeyPrincipalClass::RemotePrincipal,
            site.clone(),
        ),
        (
            local.fingerprint.clone(),
            false,
            AuthorizedKeyPrincipalClass::LocalClient,
            None,
        ),
        (
            MEMBER.to_owned(),
            true,
            AuthorizedKeyPrincipalClass::LocalClient,
            None,
        ),
        (
            local.fingerprint.clone(),
            true,
            AuthorizedKeyPrincipalClass::RemoteNode,
            site.clone(),
        ),
    ] {
        let ctx = HandlerContext::new_with_authority(
            fingerprint,
            vec![CAP.to_owned()],
            verified,
            Some(class),
            origin,
        );
        let error = report(state.clone(), ctx, json!({})).await.unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("local configured operator required"),
            "{text}"
        );
        assert!(!text.contains("replay-report config"), "{text}");
    }
    // The operator passes the check and only then meets the missing config.
    let error = report(state, local, json!({})).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("replay-report config"),
        "{error:#}"
    );
}

#[tokio::test]
async fn the_operator_gets_rows() {
    let (_tmp, _state_owner, state) = test_state::build_test_state_with_bundles();
    let state = Arc::new(state);
    // The shipped threshold is 3: three runs that each published a new
    // record for `fetch` report it.
    for (thread_id, record) in [("T-run-1", 'a'), ("T-run-2", 'b'), ("T-run-3", 'c')] {
        create_graph_run(&state, thread_id);
        publish_miss_receipt(&state, thread_id, record);
    }

    let view = report(state.clone(), local_operator(&state), json!({}))
        .await
        .unwrap();
    assert_eq!(view["schema"], "ryeos.graph_replay_report.v1");
    assert_eq!(view["never_replayed_after_runs"], 3);
    assert_eq!(view["truncated"], false);
    let rows = view["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{view}");
    let row = &rows[0];
    assert_eq!(row["graph_item_ref"], GRAPH);
    assert_eq!(row["node"], "fetch");
    assert_eq!(row["runs_observed"], 3);
    assert_eq!(row["misses"], 3);
    assert!(
        ["T-run-1", "T-run-2", "T-run-3"].contains(&row["last_miss_thread_id"].as_str().unwrap()),
        "{row}"
    );
    // A row carries only these fields: no evidence, result or content.
    let mut keys: Vec<&str> = row
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "graph_item_ref",
            "last_miss_thread_id",
            "last_record_hash",
            "misses",
            "node",
            "runs_observed",
        ]
    );

    // The member who launched the runs is refused the same view.
    let member = HandlerContext::new_with_authority(
        MEMBER.to_owned(),
        vec![CAP.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    assert!(report(state, member, json!({})).await.is_err());
}
