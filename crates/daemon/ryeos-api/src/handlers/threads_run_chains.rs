//! `threads.run_chains` — every chain of the run a thread belongs to.
//!
//! From the start thread's chain, the walk follows runtime child links
//! breadth-first: each linked child that roots a chain of its own is listed
//! with the chain and thread it was linked from, the link's relation, whether
//! the parent chain holds a signed `child_thread_spawned` event naming it
//! (`lineage: "signed"`, with that event) or only the runtime link row exists
//! (`lineage: "link_only"`), and the chain's head.
//!
//! Scope: the service gate judges the caller at the start thread's owner,
//! and the walk judges every chain on its own by the owner of its root
//! thread, with the scope the gate admitted the call at. A root chain outside
//! that scope gets the same `NotFound` as a start thread that does not exist.
//! A descendant chain outside it is listed by id only, marked withheld, and
//! the walk does not descend below it.
//!
//! Snapshot: the walk and every head are read under one hold of the state
//! store's lock (see `StateStore::run_chains`), so all heads belong to one
//! state of the store; they are the projected event rows `events.chain_replay`
//! serves.
//!
//! Bound: at most `max_chains` chains, a limit the signed service item
//! declares. A request cannot raise it; `truncated` says the walk stopped there.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::owner_filter::OwnerFilter;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_app::state_store::{RunChainRow, RunChains};
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::grant_check::Proof;

/// The capability the gate admits this service with.
const CAPABILITY: &str = "ryeos.execute.service.threads/run_chains";

/// The signed limit on how many chains one answer lists.
const MAX_CHAINS_LIMIT: &str = "max_chains";

/// The limits this handler reads from its signed item.
pub const LIMITS: &[&str] = &[MAX_CHAINS_LIMIT];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    proof: &Proof,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let max_chains = usize::try_from(ctx.service_limit(MAX_CHAINS_LIMIT)?)
        .map_err(|_| HandlerError::Internal("the max_chains limit does not fit".to_owned()))?;

    // Each chain's root owner is judged inside the walk's own store read.
    // Unknown and out of scope are one answer.
    let scope = OwnerFilter::for_call(&ctx, &state.engine.trust_store, proof, CAPABILITY);
    let run = state
        .state_store
        .run_chains(&req.thread_id, max_chains, |owner| scope.admits(owner))
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;

    Ok(answer(run))
}

/// The service's answer for one walk.
fn answer(run: RunChains) -> Value {
    json!({
        "root_chain_id": run.root_chain_id,
        "chains": run.chains.into_iter().map(chain_entry).collect::<Vec<_>>(),
        "truncated": run.truncated,
    })
}

fn chain_entry(chain: RunChainRow) -> Value {
    let head = chain.head.map(|head| {
        json!({
            "seq": head.seq,
            "event_hash": head.event_hash,
        })
    });
    match chain.link {
        None => json!({
            "chain_root_id": chain.chain_root_id,
            "parent_chain_root_id": null,
            "parent_thread_id": null,
            "relation": null,
            "lineage": null,
            "spawned_event": null,
            "head": head,
        }),
        Some(link) if chain.other_owner => json!({
            "chain_root_id": chain.chain_root_id,
            "parent_thread_id": link.parent_thread_id,
            "withheld": "other_owner",
        }),
        Some(link) => {
            let lineage = if link.spawned_event.is_some() {
                "signed"
            } else {
                "link_only"
            };
            json!({
                "chain_root_id": chain.chain_root_id,
                "parent_chain_root_id": link.parent_chain_root_id,
                "parent_thread_id": link.parent_thread_id,
                "relation": link.relation,
                "lineage": lineage,
                "spawned_event": link.spawned_event,
                "head": head,
            })
        }
    }
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/run_chains",
    endpoint: "threads.run_chains",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, &proof, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_app::event_store_service::EventReplayParams;
    use ryeos_app::service_registry::ServiceLimits;
    use ryeos_app::state_store::{ChainEventRef, NewEventRecord, NewThreadRecord, RunChainLink};
    use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
    use ryeos_runtime::grant_check::{
        CallerGrant, EntrySource, GrantEntry, Judged, Owner, Scope, Target,
    };

    const A: &str = "fp:1111111111111111111111111111111111111111111111111111111111111111";
    const B: &str = "fp:2222222222222222222222222222222222222222222222222222222222222222";

    fn event(chain: &str, seq: i64) -> ChainEventRef {
        ChainEventRef {
            chain_root_id: chain.to_owned(),
            seq,
            event_hash: format!("{chain}-{seq}"),
        }
    }

    #[test]
    fn a_chain_with_another_owner_carries_ids_only() {
        let entry = chain_entry(RunChainRow {
            chain_root_id: "T-theirs".to_owned(),
            link: Some(RunChainLink {
                parent_chain_root_id: "T-root".to_owned(),
                parent_thread_id: "T-root".to_owned(),
                relation: "follow".to_owned(),
                spawned_event: None,
            }),
            other_owner: true,
            head: None,
        });
        assert_eq!(
            entry,
            json!({
                "chain_root_id": "T-theirs",
                "parent_thread_id": "T-root",
                "withheld": "other_owner",
            })
        );
    }

    #[test]
    fn lineage_names_the_signed_event_or_says_link_only() {
        let signed = chain_entry(RunChainRow {
            chain_root_id: "T-child".to_owned(),
            link: Some(RunChainLink {
                parent_chain_root_id: "T-root".to_owned(),
                parent_thread_id: "T-root".to_owned(),
                relation: "follow".to_owned(),
                spawned_event: Some(event("T-root", 4)),
            }),
            other_owner: false,
            head: Some(event("T-child", 7)),
        });
        assert_eq!(signed["lineage"], "signed");
        assert_eq!(
            signed["spawned_event"],
            json!({"chain_root_id": "T-root", "seq": 4, "event_hash": "T-root-4"})
        );
        assert_eq!(signed["head"], json!({"seq": 7, "event_hash": "T-child-7"}));

        let link_only = chain_entry(RunChainRow {
            chain_root_id: "T-late".to_owned(),
            link: Some(RunChainLink {
                parent_chain_root_id: "T-root".to_owned(),
                parent_thread_id: "T-root".to_owned(),
                relation: "dispatch".to_owned(),
                spawned_event: None,
            }),
            other_owner: false,
            head: Some(event("T-late", 2)),
        });
        assert_eq!(link_only["lineage"], "link_only");
        assert!(link_only["spawned_event"].is_null());
        assert_eq!(link_only["relation"], "dispatch");
    }

    // ── The walk over a seeded store ──────────────────────────────────────
    //
    // Chains, all requested by A unless noted:
    //   T-root  (members T-root, T-root-2)
    //     T-root   -> T-root-2  dispatch, same chain: not a new chain
    //     T-root   -> C1        follow, with a signed spawn event
    //     T-root-2 -> C2        dispatch, link row only
    //   C1
    //     C1 -> G1  follow, with a signed spawn event
    //     C1 -> X   follow, X requested by B
    //   X   (B)
    //     X -> XG   follow: below a withheld chain, never read

    fn thread(thread_id: &str, chain_root_id: &str, owner: &str) -> NewThreadRecord {
        let hash = "a".repeat(64);
        let is_root = thread_id == chain_root_id;
        NewThreadRecord {
            thread_id: thread_id.to_owned(),
            chain_root_id: chain_root_id.to_owned(),
            kind: "tool".to_owned(),
            item_ref: "tool:test/run-chains".to_owned(),
            executor_ref: "native:test".to_owned(),
            launch_mode: "wait".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: (!is_root).then(|| chain_root_id.to_owned()),
            requested_by: Some(owner.to_owned()),
            owner: Some(identity(owner)),
            backend_kind: None,
            project_root: None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: is_root.then(|| {
                ryeos_state::objects::CapturedThreadHistoryPolicy {
                    retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                    canonical_item_ref: "tool:test/run-chains".to_owned(),
                    item_content_hash: hash.clone(),
                    item_signer_fingerprint: Some(hash.clone()),
                    item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                    kind_schema_content_hash: hash,
                    resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                        node_policy:
                            ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(
                            ),
                    },
                }
            }),
        }
    }

    /// A runtime child link row, written directly: the walk reads only the
    /// link table, and a link with no signed spawn event is exactly what a
    /// parent that settled before its spawn event leaves behind.
    fn link(state: &AppState, parent: &str, child: &str, relation: &str, at_ms: i64) {
        state
            .state_store
            .with_runtime_sql_for_test(|conn| {
                conn.execute(
                    "INSERT INTO thread_child_link
                        (child_thread_id, parent_thread_id, relation, created_at_ms)
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![child, parent, relation, at_ms],
                )?;
                Ok(())
            })
            .unwrap();
    }

    /// The parent's `child_thread_spawned` event naming `child`.
    fn spawned(state: &AppState, chain: &str, parent: &str, child: &str) -> ChainEventRef {
        let persisted = state
            .state_store
            .append_events(
                chain,
                parent,
                &[NewEventRecord {
                    event_type: ryeos_state::event_types::CHILD_THREAD_SPAWNED.to_owned(),
                    storage_class: "indexed".to_owned(),
                    payload: json!({"child_thread_id": child, "spawn_reason": "follow"}),
                }],
            )
            .unwrap();
        let record = persisted.last().unwrap();
        ChainEventRef {
            chain_root_id: record.chain_root_id.clone(),
            seq: record.chain_seq,
            event_hash: record.event_hash.clone().unwrap(),
        }
    }

    struct Seeded {
        c1_spawn: ChainEventRef,
        g1_spawn: ChainEventRef,
    }

    fn seed(state: &AppState) -> Seeded {
        let store = &state.state_store;
        for (id, chain, owner) in [
            ("T-root", "T-root", A),
            ("T-root-2", "T-root", A),
            ("C1", "C1", A),
            ("C2", "C2", A),
            ("G1", "G1", A),
            ("X", "X", B),
            ("XG", "XG", A),
        ] {
            store
                .create_thread_for_test(&thread(id, chain, owner))
                .unwrap();
        }
        link(state, "T-root", "T-root-2", "dispatch", 1);
        link(state, "T-root", "C1", "follow", 2);
        link(state, "T-root-2", "C2", "dispatch", 3);
        link(state, "C1", "G1", "follow", 4);
        link(state, "C1", "X", "follow", 5);
        link(state, "X", "XG", "follow", 6);
        let c1_spawn = spawned(state, "T-root", "T-root", "C1");
        let g1_spawn = spawned(state, "C1", "C1", "G1");
        Seeded { c1_spawn, g1_spawn }
    }

    /// The identity a test key acts for: its digest as an identity id.
    fn identity(key: &str) -> ryeos_state::principal_id::PrincipalId {
        format!("pid:v1:{}", key.strip_prefix("fp:").unwrap())
            .parse()
            .unwrap()
    }

    fn caller(key: &str, max_chains: Option<u64>) -> HandlerContext {
        let ctx = HandlerContext::new(key.to_owned(), Vec::new(), true)
            .with_identity(Some(identity(key)));
        match max_chains {
            Some(bound) => {
                ctx.with_service_limits(ServiceLimits::from_bounds([(MAX_CHAINS_LIMIT, bound)]))
            }
            None => ctx,
        }
    }

    /// The proof the one check makes for `key` holding this service's
    /// capability at `scope`, judged at a target owned by no identity the
    /// scope leaves out: the walk reads only the proof's scope.
    fn proof_at(key: &str, scope: Scope) -> Proof {
        let grant = CallerGrant {
            identity: Some(identity(key)),
            entries: vec![GrantEntry {
                capability: CAPABILITY.to_owned(),
                scope,
                resources: None,
                conditions: Judged::Met,
                source: EntrySource::Direct,
            }],
        };
        Authorizer::new()
            .check(
                &grant,
                &AuthorizationPolicy::require(CAPABILITY),
                &Target {
                    owner: Owner::Known(identity(key)),
                    resource: None,
                },
            )
            .or_else(|_| {
                Authorizer::new().check(
                    &grant,
                    &AuthorizationPolicy::require(CAPABILITY),
                    &Target {
                        owner: Owner::Known(identity(A)),
                        resource: None,
                    },
                )
            })
            .expect("the grant reaches a target")
    }

    async fn run_at(
        state: &Arc<AppState>,
        ctx: HandlerContext,
        scope: Scope,
        thread_id: &str,
    ) -> Result<Value, HandlerError> {
        let proof = proof_at(&ctx.fingerprint, scope);
        handle(
            Request {
                thread_id: thread_id.to_owned(),
            },
            ctx,
            &proof,
            state.clone(),
        )
        .await
    }

    async fn run(
        state: &Arc<AppState>,
        ctx: HandlerContext,
        thread_id: &str,
    ) -> Result<Value, HandlerError> {
        run_at(state, ctx, Scope::Own, thread_id).await
    }

    /// The last event `events.chain_replay` serves for `chain`.
    fn replay_head(state: &AppState, chain: &str) -> Value {
        let page = state
            .events
            .replay(&EventReplayParams {
                chain_root_id: Some(chain.to_owned()),
                thread_id: None,
                after_chain_seq: None,
                limit: 500,
                event_types: None,
                byte_budget: state.events.shared_replay_budget().unwrap(),
            })
            .unwrap();
        assert!(page.next_cursor.is_none(), "one page holds the chain");
        let last = page.events.last().expect("the chain has events");
        json!({"seq": last.chain_seq, "event_hash": last.event_hash})
    }

    fn entry<'a>(answer: &'a Value, chain: &str) -> &'a Value {
        answer["chains"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["chain_root_id"] == chain)
            .unwrap_or_else(|| panic!("{chain} is not listed: {answer:#}"))
    }

    #[tokio::test]
    async fn the_owner_reads_every_descendant_chain_with_its_lineage_and_head() {
        let root = tempfile::tempdir().unwrap();
        let (_store_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let seeded = seed(&state);
        let state = Arc::new(state);

        let answer = run(&state, caller(A, Some(1024)), "T-root-2")
            .await
            .unwrap();
        assert_eq!(answer["root_chain_id"], "T-root");
        assert_eq!(answer["truncated"], false);
        let order: Vec<&str> = answer["chains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["chain_root_id"].as_str().unwrap())
            .collect();
        assert_eq!(order, ["T-root", "C1", "C2", "G1", "X"], "{answer:#}");

        let root_entry = entry(&answer, "T-root");
        assert!(root_entry["parent_chain_root_id"].is_null());
        assert_eq!(root_entry["head"], replay_head(&state, "T-root"));

        let c1 = entry(&answer, "C1");
        assert_eq!(c1["parent_chain_root_id"], "T-root");
        assert_eq!(c1["parent_thread_id"], "T-root");
        assert_eq!(c1["relation"], "follow");
        assert_eq!(c1["lineage"], "signed");
        assert_eq!(c1["spawned_event"], json!(seeded.c1_spawn));
        assert_eq!(c1["head"], replay_head(&state, "C1"));

        let g1 = entry(&answer, "G1");
        assert_eq!(g1["parent_chain_root_id"], "C1");
        assert_eq!(g1["lineage"], "signed");
        assert_eq!(g1["spawned_event"], json!(seeded.g1_spawn));
        assert_eq!(g1["head"], replay_head(&state, "G1"));
    }

    #[tokio::test]
    async fn run_chains_marks_link_only_lineage() {
        let root = tempfile::tempdir().unwrap();
        let (_store_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        seed(&state);
        let state = Arc::new(state);

        let answer = run(&state, caller(A, Some(1024)), "T-root").await.unwrap();
        let c2 = entry(&answer, "C2");
        assert_eq!(c2["parent_chain_root_id"], "T-root");
        assert_eq!(c2["parent_thread_id"], "T-root-2");
        assert_eq!(c2["relation"], "dispatch");
        assert_eq!(c2["lineage"], "link_only");
        assert!(c2["spawned_event"].is_null());
        assert_eq!(c2["head"], replay_head(&state, "C2"));
    }

    #[tokio::test]
    async fn run_chains_withholds_a_descendant_chain_of_another_owner_and_stops_there() {
        let root = tempfile::tempdir().unwrap();
        let (_store_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        seed(&state);
        let state = Arc::new(state);

        let answer = run(&state, caller(A, Some(1024)), "T-root").await.unwrap();
        assert_eq!(
            entry(&answer, "X"),
            &json!({
                "chain_root_id": "X",
                "parent_thread_id": "C1",
                "withheld": "other_owner",
            })
        );
        assert!(
            !answer["chains"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["chain_root_id"] == "XG"),
            "the walk does not descend below a withheld chain: {answer:#}"
        );
    }

    #[tokio::test]
    async fn run_chains_refuses_another_owner_as_it_refuses_a_missing_thread() {
        let root = tempfile::tempdir().unwrap();
        let (_store_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        seed(&state);
        let state = Arc::new(state);

        for thread_id in ["T-root", "T-root-2", "C1"] {
            let error = run(&state, caller(B, Some(1024)), thread_id)
                .await
                .expect_err("B does not own the run");
            assert!(matches!(error, HandlerError::NotFound), "{error:?}");
        }
        let error = run(&state, caller(A, Some(1024)), "T-missing")
            .await
            .expect_err("no such thread");
        assert!(matches!(error, HandlerError::NotFound), "{error:?}");
        // B owns X, so B's run starts there and sees its own chain only.
        let theirs = run(&state, caller(B, Some(1024)), "X").await.unwrap();
        assert_eq!(theirs["root_chain_id"], "X");
        assert_eq!(theirs["chains"].as_array().unwrap().len(), 2);
        assert_eq!(entry(&theirs, "XG")["withheld"], "other_owner");
    }

    #[tokio::test]
    async fn a_scope_any_holder_reads_every_chain_of_every_owner() {
        let root = tempfile::tempdir().unwrap();
        let (_store_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        seed(&state);
        let state = Arc::new(state);

        let answer = run_at(&state, caller(B, Some(1024)), Scope::Any, "T-root")
            .await
            .unwrap();
        let order: Vec<&str> = answer["chains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["chain_root_id"].as_str().unwrap())
            .collect();
        assert_eq!(order, ["T-root", "C1", "C2", "G1", "X", "XG"], "{answer:#}");
        assert!(entry(&answer, "X").get("withheld").is_none(), "{answer:#}");
        assert_eq!(entry(&answer, "XG")["head"], replay_head(&state, "XG"));
    }

    #[tokio::test]
    async fn a_named_owners_holder_reaches_only_the_named() {
        let root = tempfile::tempdir().unwrap();
        let (_store_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        seed(&state);
        let state = Arc::new(state);

        let named_a = || Scope::NamedOwners(vec![identity(A)]);
        let answer = run_at(&state, caller(B, Some(1024)), named_a(), "T-root")
            .await
            .unwrap();
        assert_eq!(entry(&answer, "X")["withheld"], "other_owner");
        let error = run_at(&state, caller(B, Some(1024)), named_a(), "X")
            .await
            .expect_err("X is not of a named owner");
        assert!(matches!(error, HandlerError::NotFound), "{error:?}");
    }

    #[tokio::test]
    async fn run_chains_stops_at_the_signed_limit() {
        let root = tempfile::tempdir().unwrap();
        let (_store_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        seed(&state);
        let state = Arc::new(state);

        let answer = run(&state, caller(A, Some(2)), "T-root").await.unwrap();
        assert_eq!(answer["truncated"], true);
        let order: Vec<&str> = answer["chains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["chain_root_id"].as_str().unwrap())
            .collect();
        assert_eq!(order, ["T-root", "C1"]);

        let exact = run(&state, caller(A, Some(5)), "T-root").await.unwrap();
        assert_eq!(exact["truncated"], false, "{exact:#}");

        let error = run(&state, caller(A, None), "T-root")
            .await
            .expect_err("a definition with no max_chains cannot run");
        assert!(matches!(error, HandlerError::Internal(_)), "{error:?}");
    }
}
