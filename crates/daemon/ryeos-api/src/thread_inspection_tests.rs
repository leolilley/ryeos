use super::*;

#[test]
fn launch_facts_report_recorded_isolation_true_and_false_as_stored() {
    for enforced in [true, false] {
        let properties = BTreeMap::from([
            ("isolation_enforced".to_owned(), Value::Bool(enforced)),
            (
                "isolation_policy_digest".to_owned(),
                Value::String("d".repeat(64)),
            ),
        ]);
        let rows = launch_facts_rows(Ok(Some(("h".repeat(64), properties))));
        let row = &rows.as_array().unwrap()[0];
        assert_eq!(row["state"], "recorded");
        assert_eq!(row["properties"]["isolation_enforced"], enforced);
        assert_eq!(row["properties"]["isolation_policy_digest"], "d".repeat(64));
        assert!(row.get("reason").is_none());
    }
}

#[test]
fn launch_facts_without_the_isolation_property_invent_no_default() {
    let rows = launch_facts_rows(Ok(Some(("h".repeat(64), BTreeMap::new()))));
    let row = &rows.as_array().unwrap()[0];
    assert_eq!(row["state"], "recorded");
    assert_eq!(row["reason"], "isolation_enforced_not_recorded");
    assert!(row["properties"].get("isolation_enforced").is_none());
}

#[test]
fn launch_facts_state_absence_and_unreadable_evidence_explicitly() {
    let absent = launch_facts_rows(Ok(None));
    assert_eq!(absent[0]["state"], "absent");
    assert_eq!(absent[0]["reason"], "no_admitted_launch_capsule");
    assert!(absent[0].get("properties").is_none());
    let unreadable = launch_facts_rows(Err(anyhow::anyhow!("corrupt")));
    assert_eq!(unreadable[0]["state"], "unavailable");
    assert!(unreadable[0].get("properties").is_none());
}

#[test]
fn chain_usage_rows_render_every_total_as_label_value() {
    let rows = chain_usage_rows(&ryeos_state::queries::ThreadUsageTotals {
        thread_count: 2,
        completed_turns: 7,
        input_tokens: 1200,
        output_tokens: 340,
        spend_usd: 0.5,
    });
    let pairs: Vec<(&str, &str)> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["label"].as_str().unwrap(), r["value"].as_str().unwrap()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("input tokens", "1200"),
            ("output tokens", "340"),
            ("spend (USD)", "0.5000"),
            ("completed turns", "7"),
            ("threads with usage", "2"),
        ]
    );
}

#[test]
fn outcome_coverage_distinguishes_every_terminal_status_without_inventing_success() {
    use ryeos_state::objects::ThreadStatus;
    for status in [ThreadStatus::Created, ThreadStatus::Running] {
        let coverage = outcome_coverage(status, false);
        assert_eq!(coverage["state"], "pending");
        assert_eq!(
            coverage["reason"],
            "nonterminal_snapshot_has_no_outcome_fields_yet"
        );
        assert_eq!(coverage["thread_status"], status.as_str());
    }
    for status in [
        ThreadStatus::Completed,
        ThreadStatus::Failed,
        ThreadStatus::Cancelled,
        ThreadStatus::Killed,
        ThreadStatus::TimedOut,
        ThreadStatus::Continued,
    ] {
        let coverage = outcome_coverage(status, false);
        assert_eq!(coverage["state"], "absent");
        assert_eq!(
            coverage["reason"],
            "terminal_snapshot_declares_no_outcome_fields"
        );
        assert_eq!(coverage["thread_status"], status.as_str());
    }
    // A signed record may carry only error or outcome_code, not a result
    // payload. Availability describes fields, not successful completion.
    for status in [
        ThreadStatus::Created,
        ThreadStatus::Running,
        ThreadStatus::Completed,
        ThreadStatus::Failed,
        ThreadStatus::Cancelled,
        ThreadStatus::Killed,
        ThreadStatus::TimedOut,
        ThreadStatus::Continued,
    ] {
        let coverage = outcome_coverage(status, true);
        assert_eq!(coverage["state"], "available");
        assert_eq!(coverage["reason"], "signed_outcome_fields_retained");
        assert_eq!(coverage["thread_status"], status.as_str());
        assert!(coverage.get("outcome_code").is_none());
    }
}

#[test]
fn complete_signed_history_proves_an_empty_facet_map() {
    assert_eq!(
        completed_signed_facets(BTreeMap::new(), true),
        Some(BTreeMap::new())
    );
}

#[test]
fn incomplete_signed_history_does_not_publish_partial_facets() {
    let mut partial = BTreeMap::new();
    partial.insert("phase".to_string(), "new".to_string());
    assert_eq!(completed_signed_facets(partial, false), None);
}

#[test]
fn malformed_signed_facet_cannot_be_folded() {
    let mut facets = BTreeMap::new();
    assert!(!fold_inspection_facet_event(
        &mut facets,
        ryeos_state::event_types::THREAD_FACET_SET,
        ryeos_state::objects::EventDurability::Durable,
        &serde_json::json!({"key": "phase", "value": 7}),
    ));
    assert!(facets.is_empty());
}

#[test]
fn inspection_facets_keep_latest_durable_value_and_ignore_journal() {
    use ryeos_state::objects::EventDurability;
    let mut facets = BTreeMap::new();
    for (durability, value) in [
        (EventDurability::Durable, "new"),
        (EventDurability::Journal, "journal"),
        (EventDurability::Durable, "old"),
    ] {
        assert!(fold_inspection_facet_event(
            &mut facets,
            ryeos_state::event_types::THREAD_FACET_SET,
            durability,
            &serde_json::json!({"key": "phase", "value": value}),
        ));
    }
    assert_eq!(facets.get("phase").map(String::as_str), Some("new"));
}

#[test]
fn inspection_folds_the_title_facet_like_any_other_key() {
    use ryeos_state::objects::EventDurability;
    let mut facets = BTreeMap::new();
    for value in ["First title", "Renamed"] {
        assert!(fold_inspection_facet_event(
            &mut facets,
            ryeos_state::event_types::THREAD_FACET_SET,
            EventDurability::Durable,
            &serde_json::json!({"key": "title", "value": value}),
        ));
    }
    // Newest-first history: the first folded value is the latest.
    assert_eq!(facets.get("title").map(String::as_str), Some("First title"));
    let complete = completed_signed_facets(facets, true).expect("exhausted history");
    assert_eq!(complete["title"], "First title");
    assert!(completed_signed_facets(complete, false).is_none());
}

#[test]
fn execution_meta_from_full_audit_record() {
    let meta = serde_json::json!({
        "capabilities": ["ryeos.execute.tool.a", "ryeos.execute.tool.b"],
        "limits": { "turns": 25, "wall_secs": 600 },
        "effective_trust_class": "trusted_bundle",
        "model": "anthropic/claude",
    });
    let rows = execution_meta_rows(Some(&meta), "native:directive");
    let arr = rows.as_array().unwrap();
    let by_label: std::collections::HashMap<&str, &str> = arr
        .iter()
        .map(|r| (r["label"].as_str().unwrap(), r["value"].as_str().unwrap()))
        .collect();
    assert_eq!(by_label["capabilities minted"], "2");
    assert_eq!(by_label["trust class"], "trusted_bundle");
    assert_eq!(by_label["model"], "anthropic/claude");
    assert_eq!(by_label["runtime"], "native:directive");
    // Limits render as a compact key=value line.
    assert!(by_label["limits"].contains("turns=25"));
    assert!(by_label["limits"].contains("wall_secs=600"));
}

#[test]
fn execution_meta_without_audit_record_is_runtime_only() {
    let rows = execution_meta_rows(None, "native:graph");
    let arr = rows.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["label"], serde_json::json!("runtime"));
    assert_eq!(arr[0]["value"], serde_json::json!("native:graph"));
}

#[test]
fn execution_meta_drops_empty_runtime() {
    // A thread with neither an audit record nor an executor ref yields no rows
    // (the section reads empty rather than showing a blank runtime line).
    let rows = execution_meta_rows(None, "");
    assert!(rows.as_array().unwrap().is_empty());
}

#[test]
fn execution_posture_coverage_preserves_failure_reason() {
    let available = ThreadMetaRead::Available(serde_json::json!({}));
    assert_eq!(available.coverage()["state"], "available");
    let missing = ThreadMetaRead::Unavailable("audit_record_missing");
    assert_eq!(missing.coverage()["state"], "unavailable");
    assert_eq!(missing.coverage()["reason"], "audit_record_missing");
    let corrupt = ThreadMetaRead::Unavailable("audit_record_corrupt");
    assert_eq!(corrupt.coverage()["reason"], "audit_record_corrupt");
}

#[test]
fn thread_meta_requires_the_current_node_signature() {
    let directory = tempfile::tempdir().unwrap();
    let current =
        ryeos_node_runtime::identity::NodeIdentity::create(&directory.path().join("node.pem"))
            .unwrap();
    let predecessor =
        ryeos_node_runtime::identity::NodeIdentity::create(&directory.path().join("old-node.pem"))
            .unwrap();
    let body = serde_json::json!({"thread_id":"T-signed"}).to_string();
    let signed = lillux::signature::sign_content(&body, predecessor.signing_key(), "#", None);
    assert_eq!(
        verify_thread_meta_document(&signed, &current),
        Err("audit_record_signature_invalid")
    );
    assert_eq!(
        verify_thread_meta_document(&body, &current),
        Err("audit_record_signature_missing")
    );
}

#[test]
fn valid_same_node_audit_record_cannot_be_reused_for_another_thread() {
    let directory = tempfile::tempdir().unwrap();
    let node =
        ryeos_node_runtime::identity::NodeIdentity::create(&directory.path().join("node.pem"))
            .unwrap();
    let body = serde_json::json!({
        "thread_id": "T-original",
        "item_ref": "tool:original",
        "capabilities": ["ryeos.execute.tool.original"]
    })
    .to_string();
    let signed = lillux::signature::sign_content(&body, node.signing_key(), "#", None);
    let verified = verify_thread_meta_document(&signed, &node).unwrap();
    assert!(audit_record_matches_subject(
        &verified,
        "T-original",
        "tool:original"
    ));
    assert!(!audit_record_matches_subject(
        &verified,
        "T-other",
        "tool:original"
    ));
    assert!(!audit_record_matches_subject(
        &verified,
        "T-original",
        "tool:other"
    ));
}

#[test]
fn compact_limits_handles_non_object() {
    assert_eq!(
        compact_limits(&serde_json::json!("unbounded")),
        "\"unbounded\""
    );
    assert_eq!(compact_limits(&serde_json::json!({})), "{}");
}

use ryeos_app::thread_lifecycle::{FollowFact, follow_display_state, follow_role};

#[test]
fn follow_rows_none_is_empty() {
    // A non-follow thread contributes no rows — the section reads empty.
    assert!(follow_rows(None).as_array().unwrap().is_empty());
}

#[test]
fn follow_rows_suspended_parent_labels_lineage() {
    let f = FollowFact {
        role: follow_role::SUSPENDED_PARENT,
        display_state: follow_display_state::SUSPENDED,
        phase: Some("waiting".to_string()),
        follow_node: Some("n_follow".to_string()),
        child_thread_id: Some("T-child".to_string()),
        child_chain_root_id: Some("T-child".to_string()),
        // Child still running → no terminal status → the row is dropped.
        child_terminal_status: None,
        parent_successor_thread_id: Some("T-succ".to_string()),
        cohort: Some(ryeos_app::thread_lifecycle::FollowCohortProgress {
            done: 1,
            expected: 3,
        }),
    };
    let rows = follow_rows(Some(&f));
    let by_label: std::collections::HashMap<&str, &str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["label"].as_str().unwrap(), r["value"].as_str().unwrap()))
        .collect();
    assert_eq!(by_label["state"], "suspended");
    assert_eq!(by_label["phase"], "waiting");
    assert_eq!(by_label["follow node"], "n_follow");
    assert_eq!(by_label["child chain"], "T-child");
    assert_eq!(by_label["resume successor"], "T-succ");
    assert_eq!(by_label["cohort progress"], "1 done / 3 expected");
    // The still-running child contributes no terminal-status row.
    assert!(!by_label.contains_key("child status"));
}

#[test]
fn follow_rows_durable_resume_successor_is_state_plus_successor() {
    // The waiter-cleared durable form carries only role/state + successor id;
    // every child-identity row drops rather than showing a blank.
    let f = FollowFact {
        role: follow_role::RESUME_SUCCESSOR,
        display_state: follow_display_state::RESUMED,
        phase: None,
        follow_node: None,
        child_thread_id: None,
        child_chain_root_id: None,
        child_terminal_status: None,
        parent_successor_thread_id: Some("T-succ".to_string()),
        cohort: None,
    };
    let rows = follow_rows(Some(&f));
    let arr = rows.as_array().unwrap();
    let by_label: std::collections::HashMap<&str, &str> = arr
        .iter()
        .map(|r| (r["label"].as_str().unwrap(), r["value"].as_str().unwrap()))
        .collect();
    assert_eq!(by_label["state"], "resumed");
    assert_eq!(by_label["resume successor"], "T-succ");
    assert_eq!(arr.len(), 2, "only state + successor survive: {arr:?}");
}
