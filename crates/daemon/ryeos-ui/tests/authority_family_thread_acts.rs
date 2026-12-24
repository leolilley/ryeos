//! The thread acts through the real `/execute` route: every path that
//! carries interrupt, follow-up or decline, once per act value and per scope
//! case, recorded in `authority_act_table.yaml`.
//!
//! Scope cases, each a planted key with a grant of its own:
//! - `own_on_own`: the act paths' capabilities and the three acts at scope
//!   own, on its own thread;
//! - `any_on_other`: the same at scope any, on another identity's thread;
//! - `own_on_other`: the same at scope own, on another identity's thread;
//! - `base_only`: the act paths' capabilities alone at scope own, on its own
//!   thread.
//!
//! The planted threads have no runtime and no hosted session, so a call the
//! gate admits stops where the handler finds nothing to act on; the cell
//! still shows the gate's answer. A routed command reads its signed route
//! word only once a hosted session is admitted for the chain; the planted
//! node has none, so its rows show the judgement at the chain's owner, and
//! the executor's act tests judge each word.
//!
//! When the live answers differ from the file, the test prints the whole
//! file as it would be, between two marker lines, and fails.

use std::path::{Path, PathBuf};

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, plant_thread, request_body};
use shapes::{Planted, fingerprint, key, planted_node, scoped_grant_until};

const TABLE: &str = "tests/authority_act_table.yaml";
const BEGIN: &str = "----- BEGIN authority_act_table.yaml -----";
const END: &str = "----- END authority_act_table.yaml -----";

const HEADER: &str = "\
# The thread act table: every path that carries interrupt, follow-up or
# decline, once per act value and per scope case, through the real
# /execute route. Written by
# crates/daemon/ryeos-ui/tests/authority_family_thread_acts.rs; the cell
# form is the one of authority_answer_table.yaml.
#
# Scope cases: own_on_own (the act paths' capabilities and the three acts
# at scope own, on its own thread); any_on_other (the same at scope any,
# on another identity's thread); own_on_other (the same at scope own, on
# another identity's thread); base_only (the act paths' capabilities
# alone, at scope own, on its own thread).
#
# The planted threads have no runtime and no hosted session: a call the
# gate admits stops where the handler finds nothing to act on.
";

const STACK_BYTES: usize = 64 << 20;
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

const THREAD_OF_OWN: &str = "T-00000000-0000-4000-8000-0000000000d1";
const THREAD_OF_BASE: &str = "T-00000000-0000-4000-8000-0000000000d2";

const ACTS: [&str; 3] = [
    "ryeos.act.thread.interrupt",
    "ryeos.act.thread.followup",
    "ryeos.act.thread.decline",
];

const SERVICES: [&str; 4] = [
    "commands/submit",
    "threads/input",
    "worker-executions/command",
    "worker-executions/resolve-approval",
];

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Table {
    rows: Vec<Row>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Row {
    service: String,
    value: String,
    cells: Cells,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Cells {
    own_on_own: String,
    any_on_other: String,
    own_on_other: String,
    base_only: String,
}

/// One row's path and act value, and its request naming `thread`.
struct Case {
    service: &'static str,
    value: &'static str,
    params: fn(&str) -> Value,
}

/// The rows, in the order they are called. The two commands that end a
/// thread go last, so no earlier row meets an ended thread.
fn cases() -> Vec<Case> {
    fn command(thread: &str, command_type: &str) -> Value {
        json!({"thread_id": thread, "command_type": command_type})
    }
    fn input(thread: &str, intent: Value) -> Value {
        let mut params = json!({
            "input": "act-table",
            "target": {"kind": "thread", "thread_id": thread},
        });
        if !intent.is_null() {
            params["intent"] = intent;
        }
        params
    }
    fn approval(thread: &str, accept: bool) -> Value {
        json!({
            "chain_root_id": thread,
            "approval_id": "act-table",
            "request_digest": "act-table",
            "option_set_digest": "act-table",
            "accept": accept,
        })
    }
    vec![
        Case {
            service: "commands/submit",
            value: "interrupt",
            params: |thread| command(thread, "interrupt"),
        },
        Case {
            service: "commands/submit",
            value: "continue",
            params: |thread| command(thread, "continue"),
        },
        Case {
            service: "threads/input",
            value: "interrupt",
            params: |thread| input(thread, json!("interrupt")),
        },
        Case {
            service: "threads/input",
            value: "steer",
            params: |thread| input(thread, json!("steer")),
        },
        Case {
            service: "threads/input",
            value: "absent",
            params: |thread| input(thread, Value::Null),
        },
        Case {
            service: "worker-executions/resolve-approval",
            value: "decline",
            params: |thread| approval(thread, false),
        },
        Case {
            service: "worker-executions/resolve-approval",
            value: "accept",
            params: |thread| approval(thread, true),
        },
        Case {
            service: "worker-executions/command",
            value: "turn.start",
            params: |thread| {
                json!({
                    "chain_root_id": thread,
                    "idempotency_key": "act-table",
                    "route_id": "turn.start",
                    "payload": {},
                })
            },
        },
        Case {
            service: "commands/submit",
            value: "kill",
            params: |thread| command(thread, "kill"),
        },
        Case {
            service: "commands/submit",
            value: "cancel",
            params: |thread| command(thread, "cancel"),
        },
    ]
}

struct Family {
    api: ApiState,
    own: Ed25519SigningKey,
    any: Ed25519SigningKey,
    own_other: Ed25519SigningKey,
    base: Ed25519SigningKey,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Family {
    let bases: Vec<String> = SERVICES
        .iter()
        .map(|service| format!("ryeos.execute.service.{service}"))
        .collect();
    let mut with_acts = bases.clone();
    with_acts.extend(ACTS.map(str::to_owned));
    let Planted {
        _tmp,
        _owner,
        state,
        ..
    } = planted_node();
    let (own, any, own_other, base) = (key(0xd1), key(0xd2), key(0xd3), key(0xd4));
    scoped_grant_until(&state, &own, &with_acts, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &any, &with_acts, GrantScope::Any, UNTIL);
    scoped_grant_until(&state, &own_other, &with_acts, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &base, &bases, GrantScope::Own, UNTIL);
    plant_thread(&state, THREAD_OF_OWN, &fingerprint(&own));
    plant_thread(&state, THREAD_OF_BASE, &fingerprint(&base));
    Family {
        api: api_state(state),
        own,
        any,
        own_other,
        base,
        _owner,
        _tmp,
    }
}

async fn cell(family: &Family, signer: &Ed25519SigningKey, case: &Case, thread: &str) -> String {
    let body = request_body(case.service, (case.params)(thread), None);
    let (cell, detail) = call(&family.api, Some(signer), None, &body).await;
    println!(
        "{} {} {}: {cell}: {detail}",
        case.service,
        case.value,
        fingerprint(signer)
    );
    cell
}

async fn live() -> Table {
    let family = plant();
    let mut rows = Vec::new();
    for case in cases() {
        let cells = Cells {
            own_on_own: cell(&family, &family.own, &case, THREAD_OF_OWN).await,
            any_on_other: cell(&family, &family.any, &case, THREAD_OF_OWN).await,
            own_on_other: cell(&family, &family.own_other, &case, THREAD_OF_OWN).await,
            base_only: cell(&family, &family.base, &case, THREAD_OF_BASE).await,
        };
        rows.push(Row {
            service: case.service.to_owned(),
            value: case.value.to_owned(),
            cells,
        });
    }
    rows.sort_by(|a, b| (&a.service, &a.value).cmp(&(&b.service, &b.value)));
    Table { rows }
}

fn table_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(TABLE)
}

fn render(table: &Table) -> String {
    format!("{HEADER}{}", serde_yaml::to_string(table).unwrap())
}

#[test]
fn every_act_path_answers_its_recorded_cell_for_each_scope_case() {
    ryeos_engine::skip_without_live_bundles!();
    let answered = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(live())
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    let text = std::fs::read_to_string(table_path()).unwrap_or_default();
    let recorded: Option<Table> = serde_yaml::from_str(&text).ok();
    if recorded.as_ref() != Some(&answered) || text != render(&answered) {
        println!("{BEGIN}\n{}{END}", render(&answered));
        panic!("the live act answers differ from {TABLE}");
    }
}
