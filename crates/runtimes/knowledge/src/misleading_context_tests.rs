//! Regression tests for the cases in which knowledge composition could hand a
//! model misleading context: an item that does not fit, an item the caller
//! excluded, an item composed twice, an item the root does not reach, an item
//! no pinned key vouches for, and a graph that is malformed or cyclic.
//!
//! Each test asserts the rule stated in the table below, not merely what the
//! code returns today. Token counts are measured from the code's own
//! estimator on the fixture, so a change to the estimator's policy moves the
//! numbers and not the rules.
//!
//! | Failure mode | Rule (where it lives) | Test |
//! | --- | --- | --- |
//! | An item over budget | It is omitted whole with `OverBudget`, never truncated; a later item that fits is still composed (`compose.rs`, budget check) | `an_item_over_budget_is_omitted_whole_and_a_later_smaller_item_still_fits` |
//! | A budget that is exactly met | An item whose tokens equal the remaining budget fits (`compose.rs`, `>` not `>=`) | covered by `compose_includes_item_at_exact_budget_boundary` in `compose.rs` |
//! | Ordering | Ancestors deepest first, then the root, then references in edge declaration order; never by relevance (`ordering.rs`) | `order_is_ancestors_then_root_then_references_whatever_the_edge_order` |
//! | An excluded item | It is omitted with `Excluded`, costs no budget and its content never appears (`compose.rs`, exclusion) | `an_excluded_item_costs_nothing_and_never_appears` |
//! | An item already composed in an earlier position | The later position omits it as `Excluded` and does not compose it again (`compose.rs`, `already_emitted`) | `an_item_composed_in_an_earlier_position_is_not_composed_again` |
//! | Position order | `system`, `before`, `after`, then any other position in name order (`compose.rs`, `determine_position_order`) | `positions_compose_in_the_fixed_order_and_others_alphabetically` |
//! | An unrelated item | An item present in `items_by_ref` but not reached from the root by an edge is never rendered (`ordering.rs`) | `an_item_the_root_does_not_reach_is_never_rendered` |
//! | A stale or contradicting item | The runtime has no notion of staleness: a reachable item is composed as written, so it must be excluded by the caller; the test pins that it is rendered and carries no marker (`render.rs`) | `a_reachable_item_is_composed_as_written_with_no_staleness_marker` |
//! | An item no pinned key vouches for | Its header carries the trust note; a pinned item's header carries none (`render.rs`, `trust_note`) | `an_item_no_pinned_key_vouches_for_says_so_in_its_header` |
//! | An extends cycle | The walk visits each item once and ends (`ordering.rs`, `visited`) | `an_extends_cycle_ends_and_composes_each_item_once` |
//! | An edge to an item that was not supplied | An internal error naming it, not a silent skip (`compose.rs`) | `an_edge_to_a_missing_item_is_an_error_naming_it` |

use std::collections::BTreeMap;

use ryeos_runtime::method_wire::{
    EdgeKind, GraphEdge, SingleRootPayload, TrustClass, VerifiedItem,
};

use crate::compose::{compose, compose_positions};
use crate::types::{
    ComposeArgs, ComposeContextPayload, ComposeOutput, ComposePayload, KnowledgeError,
    OmissionReason,
};

fn item(content: &str, trust_class: TrustClass) -> VerifiedItem {
    VerifiedItem {
        raw_content: content.to_string(),
        raw_content_digest: format!("sha256:{content}"),
        metadata: serde_json::json!({}),
        trust_class,
    }
}

fn pinned(content: &str) -> VerifiedItem {
    item(content, TrustClass::TrustedBundle)
}

fn edge(from: &str, to: &str, kind: EdgeKind) -> GraphEdge {
    GraphEdge {
        from: from.to_string(),
        to: to.to_string(),
        kind,
        depth_from_root: Some(1),
    }
}

fn config() -> BTreeMap<String, serde_json::Value> {
    BTreeMap::from([(
        "token_estimation".to_string(),
        serde_json::json!({
            "policy": {"provider": "heuristic", "chars_per_token": 4.0, "reserve_ratio": 0.10}
        }),
    )])
}

fn single(
    root: &str,
    items: Vec<(&str, VerifiedItem)>,
    edges: Vec<GraphEdge>,
    budget: usize,
    exclude: &[&str],
) -> ComposePayload {
    ComposePayload {
        root: SingleRootPayload {
            root_ref: root.to_string(),
            items_by_ref: items
                .into_iter()
                .map(|(name, value)| (name.to_string(), value))
                .collect(),
            edges,
        },
        args: ComposeArgs {
            token_budget: budget,
            exclude_refs: exclude.iter().map(|name| name.to_string()).collect(),
            position: None,
        },
    }
}

fn run(payload: &ComposePayload) -> ComposeOutput {
    compose(payload, &config()).expect("compose")
}

fn composed_ids(output: &ComposeOutput) -> Vec<&str> {
    output
        .composition
        .resolved_items
        .iter()
        .map(|resolved| resolved.item_id.as_str())
        .collect()
}

fn tokens_of(output: &ComposeOutput, id: &str) -> usize {
    output
        .composition
        .resolved_items
        .iter()
        .find(|resolved| resolved.item_id == id)
        .unwrap_or_else(|| panic!("{id} was not composed"))
        .tokens
}

#[test]
fn an_item_over_budget_is_omitted_whole_and_a_later_smaller_item_still_fits() {
    let big = "word ".repeat(400);
    let items = vec![
        ("root", pinned("root body")),
        ("big", pinned(&big)),
        ("small", pinned("small body")),
    ];
    let edges = vec![
        edge("root", "big", EdgeKind::References),
        edge("root", "small", EdgeKind::References),
    ];
    let all = run(&single(
        "root",
        items.clone(),
        edges.clone(),
        1_000_000,
        &[],
    ));
    let budget = tokens_of(&all, "root") + tokens_of(&all, "small");
    assert!(budget < tokens_of(&all, "big"), "fixture: big must not fit");

    let output = run(&single("root", items, edges, budget, &[]));

    assert_eq!(composed_ids(&output), vec!["root", "small"]);
    let omitted: Vec<_> = output
        .composition
        .items_omitted
        .iter()
        .map(|omitted| (omitted.item_id.as_str(), omitted.reason))
        .collect();
    assert_eq!(omitted, vec![("big", OmissionReason::OverBudget)]);
    assert!(
        !output.content.contains("word word"),
        "an omitted item left text behind"
    );
    assert!(!output.content.contains('…') && !output.content.contains("..."));
    assert!(output.tokens_used <= output.token_budget);
}

#[test]
fn order_is_ancestors_then_root_then_references_whatever_the_edge_order() {
    let items = vec![
        ("root", pinned("root")),
        ("parent", pinned("parent")),
        ("grand", pinned("grand")),
        ("ref-a", pinned("ref a")),
        ("ref-b", pinned("ref b")),
    ];
    // References are declared before the extends chain and out of name order.
    let edges = vec![
        edge("root", "ref-b", EdgeKind::References),
        edge("root", "ref-a", EdgeKind::References),
        edge("root", "parent", EdgeKind::Extends),
        edge("parent", "grand", EdgeKind::Extends),
    ];
    let output = run(&single("root", items, edges, 1_000_000, &[]));
    assert_eq!(
        composed_ids(&output),
        vec!["grand", "parent", "root", "ref-b", "ref-a"]
    );
}

#[test]
fn an_excluded_item_costs_nothing_and_never_appears() {
    let items = vec![
        ("root", pinned("root body")),
        ("gone", pinned("secret-text")),
    ];
    let edges = vec![edge("root", "gone", EdgeKind::References)];
    let without = run(&single("root", items.clone(), vec![], 1_000_000, &[]));

    let output = run(&single("root", items, edges, 1_000_000, &["gone"]));

    assert_eq!(composed_ids(&output), vec!["root"]);
    assert!(!output.content.contains("secret-text"));
    assert_eq!(output.tokens_used, without.tokens_used);
    let omitted: Vec<_> = output
        .composition
        .items_omitted
        .iter()
        .map(|omitted| (omitted.item_id.as_str(), omitted.reason))
        .collect();
    assert_eq!(omitted, vec![("gone", OmissionReason::Excluded)]);
}

fn positions(
    items: Vec<(&str, VerifiedItem)>,
    edges: Vec<GraphEdge>,
    roots: &[(&str, &[&str])],
) -> ComposeContextPayload {
    ComposeContextPayload {
        items_by_ref: items
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect(),
        edges,
        roots_by_position: roots
            .iter()
            .map(|(position, refs)| {
                (
                    position.to_string(),
                    refs.iter().map(|name| name.to_string()).collect(),
                )
            })
            .collect(),
        per_position_budget: BTreeMap::new(),
        default_budget: 1_000_000,
    }
}

#[test]
fn an_item_composed_in_an_earlier_position_is_not_composed_again() {
    let payload = positions(
        vec![
            ("shared", pinned("shared-text")),
            ("later", pinned("later-text")),
        ],
        vec![],
        &[("system", &["shared"]), ("after", &["shared", "later"])],
    );
    let rendered = compose_positions(&payload, &config())
        .expect("positions")
        .rendered;

    assert!(rendered["system"].content.contains("shared-text"));
    assert!(!rendered["after"].content.contains("shared-text"));
    assert!(rendered["after"].content.contains("later-text"));
    let omitted: Vec<_> = rendered["after"]
        .composition
        .items_omitted
        .iter()
        .map(|omitted| (omitted.item_id.as_str(), omitted.reason))
        .collect();
    assert_eq!(omitted, vec![("shared", OmissionReason::Excluded)]);
    assert_eq!(rendered["after"].composition.resolved_items.len(), 1);
}

#[test]
fn positions_compose_in_the_fixed_order_and_others_alphabetically() {
    // A later position that names an earlier one's item is what makes the
    // order observable: whichever position runs first keeps the item.
    let payload = positions(
        vec![("x", pinned("x-text"))],
        vec![],
        &[
            ("zebra", &["x"]),
            ("alpha", &["x"]),
            ("after", &["x"]),
            ("system", &["x"]),
        ],
    );
    let rendered = compose_positions(&payload, &config())
        .expect("positions")
        .rendered;
    assert!(
        rendered["system"].content.contains("x-text"),
        "system is first"
    );
    for later in ["after", "alpha", "zebra"] {
        assert!(
            !rendered[later].content.contains("x-text"),
            "{later} ran before system"
        );
    }

    let payload = positions(
        vec![("x", pinned("x-text"))],
        vec![],
        &[("zebra", &["x"]), ("alpha", &["x"]), ("after", &["x"])],
    );
    let rendered = compose_positions(&payload, &config())
        .expect("positions")
        .rendered;
    assert!(
        rendered["after"].content.contains("x-text"),
        "after precedes other names"
    );
    assert!(!rendered["alpha"].content.contains("x-text"));

    let payload = positions(
        vec![("x", pinned("x-text"))],
        vec![],
        &[("zebra", &["x"]), ("alpha", &["x"])],
    );
    let rendered = compose_positions(&payload, &config())
        .expect("positions")
        .rendered;
    assert!(
        rendered["alpha"].content.contains("x-text"),
        "other names run in name order"
    );
    assert!(!rendered["zebra"].content.contains("x-text"));
}

#[test]
fn an_item_the_root_does_not_reach_is_never_rendered() {
    let items = vec![
        ("root", pinned("root body")),
        ("orphan", pinned("orphan-text")),
    ];
    let output = run(&single("root", items, vec![], 1_000_000, &[]));
    assert_eq!(composed_ids(&output), vec!["root"]);
    assert!(!output.content.contains("orphan-text"));
    assert!(output.composition.items_omitted.is_empty());
}

#[test]
fn a_reachable_item_is_composed_as_written_with_no_staleness_marker() {
    // The runtime cannot tell a stale or contradicting item from a current
    // one. A caller that knows an item is superseded must exclude it.
    let items = vec![
        ("root", pinned("The limit is 10.")),
        ("old", pinned("The limit is 5. (superseded)")),
    ];
    let edges = vec![edge("root", "old", EdgeKind::References)];
    let output = run(&single("root", items, edges, 1_000_000, &[]));
    assert_eq!(composed_ids(&output), vec!["root", "old"]);
    assert!(output.content.contains("The limit is 5. (superseded)"));
    assert!(!output.content.to_lowercase().contains("stale"));
}

#[test]
fn an_item_no_pinned_key_vouches_for_says_so_in_its_header() {
    let items = vec![
        ("root", pinned("root body")),
        (
            "project",
            item("project body", TrustClass::UntrustedProject),
        ),
        ("loose", item("loose body", TrustClass::Unsigned)),
    ];
    let edges = vec![
        edge("root", "project", EdgeKind::References),
        edge("root", "loose", EdgeKind::References),
    ];
    let output = run(&single("root", items, edges, 1_000_000, &[]));
    let header = |id: &str| {
        output
            .content
            .lines()
            .find(|line| line.starts_with("## ") && line.contains(id))
            .unwrap_or_else(|| panic!("no header for {id}"))
            .to_string()
    };
    assert!(
        !header("root").contains('('),
        "a pinned item carries no note"
    );
    assert!(header("project").contains("untrusted_project"));
    assert!(header("loose").contains("unsigned"));
    let classes: Vec<_> = output
        .composition
        .resolved_items
        .iter()
        .map(|resolved| (resolved.item_id.as_str(), resolved.trust_class))
        .collect();
    assert_eq!(
        classes,
        vec![
            ("root", None),
            ("project", Some(TrustClass::UntrustedProject)),
            ("loose", Some(TrustClass::Unsigned)),
        ]
    );
}

#[test]
fn an_extends_cycle_ends_and_composes_each_item_once() {
    let items = vec![("a", pinned("a body")), ("b", pinned("b body"))];
    let edges = vec![
        edge("a", "b", EdgeKind::Extends),
        edge("b", "a", EdgeKind::Extends),
    ];
    let output = run(&single("a", items, edges, 1_000_000, &[]));
    let ids = composed_ids(&output);
    assert_eq!(ids.iter().filter(|id| **id == "a").count(), 1);
    assert_eq!(ids.iter().filter(|id| **id == "b").count(), 1);
}

#[test]
fn an_edge_to_a_missing_item_is_an_error_naming_it() {
    let items = vec![("root", pinned("root body"))];
    let edges = vec![edge("root", "ghost", EdgeKind::References)];
    let error = compose(&single("root", items, edges, 1_000_000, &[]), &config())
        .expect_err("a missing item must not be skipped");
    match error {
        KnowledgeError::Internal(message) => assert!(message.contains("ghost"), "{message}"),
        other => panic!("expected an internal error, got {other:?}"),
    }
}
