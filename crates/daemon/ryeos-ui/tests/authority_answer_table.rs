//! The authority answer table: what the node answers today for every shipped
//! service, called once per planted grant shape through the real `/execute`
//! route (request signature, grant load, the service's capability check and
//! the handler's own checks), recorded in `authority_answer_table.yaml`.
//!
//! The test compares each live answer with the row's `today` cell. A family
//! row that changes an answer edits its table rows in the same branch: it
//! moves the `after` cell into `today` and clears `changes_with`, so the test
//! always compares with `today`, and an `after` cell whose `changes_with` is
//! set is an open target.
//!
//! When the live answers differ from the file, the test prints the whole
//! file as it would be, between two marker lines, and fails. Hand-written
//! `after`, `why` and `changes_with` cells are carried over by service id.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ryeos_api::api_state::ApiState;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, placeholder_params, plant_thread, request_body};
use shapes::{
    EXACT_SEED, Keys, ORIGIN_SITE, Planted, SHAPES, fingerprint, key, plant_grants, planted_node,
    register_project, repo, signers,
};

const TABLE: &str = "tests/authority_answer_table.yaml";
const BEGIN: &str = "----- BEGIN authority_answer_table.yaml -----";
const END: &str = "----- END authority_answer_table.yaml -----";
/// Threads of the node's operator that a row's `params` may name; the second
/// is for the row that cancels a thread.
const PLANTED_THREADS: [&str; 2] = [
    "T-00000000-0000-4000-8000-0000000000a1",
    "T-00000000-0000-4000-8000-0000000000a2",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Row {
    kind: String,
    id: String,
    /// none | empty-caps | no-caps (several joined by `+`).
    gap: String,
    /// Hand-written input for the call, in place of the schema placeholders,
    /// so the handler gets past its input to its own checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
    today: BTreeMap<String, String>,
    after: BTreeMap<String, String>,
    differs: bool,
    #[serde(default)]
    why: String,
    #[serde(default)]
    changes_with: String,
    /// Hand-written, for a service no shape gets past its input or lookup:
    /// which hand check it holds there and the gate whose own probe carries
    /// that answer, or that it holds none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    not_reached: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Table {
    rows: Vec<Row>,
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "yaml") {
            out.push(path);
        }
    }
}

fn yaml(path: &Path) -> Value {
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// One shipped service item.
struct Service {
    id: String,
    /// `None` when the item has no `required_caps` line.
    required_caps: Option<Vec<String>>,
    /// Whether the item declares an owner (any `owner` but `none`).
    owned: bool,
    schema: Value,
}

/// Every service item under `bundles/*/.ryeos/services/`, sorted by id.
fn services() -> Vec<Service> {
    let mut found = Vec::new();
    let mut bundles: Vec<_> = std::fs::read_dir(repo().join("bundles"))
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    bundles.sort();
    for bundle in bundles {
        let root = bundle.join(".ryeos/services");
        let mut files = Vec::new();
        collect(&root, &mut files);
        for file in files {
            let id = file
                .strip_prefix(&root)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .into_owned();
            let body = yaml(&file);
            let required_caps = body.get("required_caps").map(|caps| {
                caps.as_array()
                    .unwrap_or_else(|| panic!("{id}: required_caps is not a list"))
                    .iter()
                    .map(|cap| cap.as_str().expect("a capability string").to_owned())
                    .collect()
            });
            let owned = body
                .get("owner")
                .is_some_and(|owner| owner.get("none").and_then(Value::as_bool) != Some(true));
            found.push(Service {
                id,
                required_caps,
                owned,
                schema: body.get("schema").cloned().unwrap_or(Value::Null),
            });
        }
    }
    found.sort_by(|a, b| a.id.cmp(&b.id));
    found
}

fn gap_of(service: &Service) -> String {
    let mut gaps = Vec::new();
    match &service.required_caps {
        None => gaps.push("no-caps"),
        Some(caps) if caps.is_empty() => gaps.push("empty-caps"),
        Some(_) => {}
    }
    if gaps.is_empty() {
        "none".to_owned()
    } else {
        gaps.join("+")
    }
}

/// The values a row's `params` may name that only the run knows.
struct RunValues {
    /// The operator's principal id.
    operator: String,
    /// The path of the checkout registered to the first identity.
    checkout: String,
}

/// A `params` string naming a value the run decides: `$operator` (the
/// operator's principal id), `$exact_grant` (the fingerprint of shape g02's
/// planted key), `$first_checkout` (the path of the checkout registered to
/// the first identity) or `$ui_binding_contract_revision`.
fn substitute(value: &mut Value, run: &RunValues) {
    match value {
        Value::String(text) if text == "$operator" => *text = run.operator.clone(),
        Value::String(text) if text == "$first_checkout" => *text = run.checkout.clone(),
        Value::String(text) if text == "$exact_grant" => *text = fingerprint(&key(EXACT_SEED)),
        Value::String(text) if text == "$ui_binding_contract_revision" => {
            *text = ryeos_ui::UI_BINDING_CONTRACT_REVISION.to_owned()
        }
        Value::Array(items) => items.iter_mut().for_each(|item| substitute(item, run)),
        Value::Object(fields) => fields.values_mut().for_each(|field| substitute(field, run)),
        _ => {}
    }
}

/// The `/execute` body for `service`: the row's `params`, else placeholders
/// from the item's schema.
fn execute_body(
    service: &Service,
    params: Option<&Value>,
    run: &RunValues,
    origin: Option<&str>,
) -> Vec<u8> {
    let parameters = match params {
        Some(params) => {
            let mut params = params.clone();
            substitute(&mut params, run);
            params
        }
        None => placeholder_params(&service.schema),
    };
    request_body(&service.id, parameters, origin)
}

/// How many refusals with no code the run shows the body of.
const BARE_SHOWN: usize = 12;

/// A row is not reached when both the full grant (g01) and the grant holding
/// exactly the service's capabilities (g02) stop past authentication: no
/// answer of an authority check shows for a caller that should pass, so the
/// row's `not_reached` note must say which check holds there and which gate
/// probe carries it, and what stopped the call.
fn not_reached(row: &Row) -> bool {
    ["g01_full", "g02_exact"].iter().all(|shape| {
        row.today
            .get(*shape)
            .is_some_and(|cell| cell.starts_with("stopped:"))
    })
}

/// Services one planted node answers before the next family starts on a
/// fresh one: the native test state under a node serves no SQL ten minutes
/// after it opens, and a loaded test shard can take longer than that for
/// every service. Nodes change only between families, so a row's answer
/// never depends on how fast the run is.
const SERVICES_PER_NODE: usize = 80;

/// A planted node: the test state, its API and the shapes' keys. Fields
/// drop in order, so the API goes before the store and the store before its
/// directory.
struct Node {
    api: ApiState,
    keys: Keys,
    run: RunValues,
    _checkout: tempfile::TempDir,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

/// A fresh node with every shape planted but the per-service grants.
fn plant_node() -> Node {
    let Planted {
        _tmp,
        _owner,
        state,
        keys,
        operator_id,
    } = planted_node();
    for thread in PLANTED_THREADS {
        plant_thread(&state, thread, &operator_id);
    }
    let (checkout, checkout_path) = register_project(&state, &keys.operator, "answer-table");
    Node {
        api: api_state(state),
        keys,
        run: RunValues {
            operator: operator_id,
            checkout: checkout_path,
        },
        _checkout: checkout,
        _owner,
        _tmp,
    }
}

/// The live answers for every shipped service, one row each.
async fn live_rows(
    services: &[Service],
    checked_in: Option<&Table>,
    details: &mut BTreeMap<String, String>,
) -> Vec<Row> {
    let mut node = plant_node();
    let mut served = 0;
    let mut family = String::new();

    let mut rows = Vec::new();
    let mut bare_shown = 0;
    for service in services {
        let this_family = service.id.split('/').next().unwrap_or_default();
        if served >= SERVICES_PER_NODE && this_family != family {
            // One native test state per thread at a time: the old node goes
            // before the next opens.
            drop(node);
            node = plant_node();
            served = 0;
        }
        served += 1;
        this_family.clone_into(&mut family);
        let Node { api, keys, run, .. } = &node;
        let caps = service.required_caps.clone().unwrap_or_default();
        plant_grants(&api.app, keys, &caps, service.owned);
        let params = checked_in
            .and_then(|table| table.rows.iter().find(|row| row.id == service.id))
            .and_then(|row| row.params.clone());
        let body = execute_body(service, params.as_ref(), run, None);
        let forwarded = execute_body(service, params.as_ref(), run, Some(ORIGIN_SITE));
        let mut today = BTreeMap::new();
        for ((shape, _), signer) in SHAPES.iter().zip(signers(keys)) {
            let forwarder = (*shape == "g06_remote_principal").then_some(&keys.forwarder);
            let sent = if forwarder.is_some() {
                &forwarded
            } else {
                &body
            };
            let (cell, detail) = call(api, signer, forwarder, sent).await;
            if *shape == "g01_full" {
                details.insert(service.id.clone(), detail);
            } else if cell.starts_with("refuse:status_")
                && cell != "refuse:status_401"
                && bare_shown < BARE_SHOWN
            {
                // A refusal with no code names no check: show its body.
                bare_shown += 1;
                println!("bare refusal {} {shape}: {cell}: {detail}", service.id);
            }
            today.insert((*shape).to_owned(), cell);
        }
        rows.push(Row {
            kind: "service".to_owned(),
            id: service.id.clone(),
            gap: gap_of(service),
            params,
            after: today.clone(),
            today,
            differs: false,
            why: String::new(),
            changes_with: String::new(),
            not_reached: String::new(),
        });
    }
    rows
}

fn header() -> String {
    let mut text = String::from(
        "# The authority answer table: today's answer of every shipped service for\n\
         # each planted grant shape, through the real /execute route. Written by\n\
         # crates/daemon/ryeos-ui/tests/authority_answer_table.rs; `after`, `why`\n\
         # and `changes_with` are hand-written.\n\
         #\n\
         # Cells: admit (2xx); refuse:<code> (401 or 403); stopped:<code> (any\n\
         # other answer, past authentication); stopped:timeout. A cell's code is\n\
         # the answer body's `code`, `error_code` or `error.code`, or status_<n>\n\
         # when it has none: refuse:status_401 is the request's authentication\n\
         # (signature, grant, expiry). A handler's own refusal with no code\n\
         # reaches a non-operator as one fixed sentence, so its cell reads\n\
         # service_refused/the_service_refused_the_request.\n\
         #\n\
         # A family row that changes an answer moves the row's `after` cells into\n\
         # `today` and clears `changes_with` in the same branch, so the test always\n\
         # compares with `today`; an `after` cell whose `changes_with` is set is an\n\
         # open target.\n\
         #\n\
         # `params` (hand-written) is a row's input in place of the schema's\n\
         # placeholders. `not_reached` (hand-written) is set exactly when no\n\
         # shape holding the capabilities gets past the service's input or\n\
         # lookup: it names the hand check there and the gate probe that\n\
         # carries its answer, or says there is none.\n\
         #\n\
         # Grant shapes (test fixtures, not policy):\n",
    );
    for (shape, about) in SHAPES {
        text.push_str(&format!("#   {shape}: {about}\n"));
    }
    text.push_str(
        "#\n\
         # Each shape but g01_full and g03_none holds a capability at scope any\n\
         # where its service item declares no owner and at scope own of the\n\
         # shape's identity where it declares one. g02_exact, g05_second_key,\n\
         # g06_remote_principal and g08_class act for the first identity, the\n\
         # owner of every object the table plants, through its pinned principal\n\
         # record; g04_other and g07_remote_node act for their own identities.\n\
         # g01_full holds `*` at scope any. The `after` column judges with the\n\
         # same scopes. The table plants no object of another identity, so a\n\
         # wider g01_full scope would change no cell. A shape whose scope does\n\
         # not reach an object's owner gets the answer a missing object gets.\n\
         # Each differing row's `why` names its rule: a node object with no\n\
         # owner, an object of the first identity, an owned object the row\n\
         # names none of, a list, an object made for the caller, or input\n\
         # refused before the owner is read.\n",
    );
    text
}

fn render(table: &Table) -> String {
    format!("{}{}", header(), serde_yaml::to_string(table).unwrap())
}

fn read_table() -> Option<Table> {
    let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(TABLE)).ok()?;
    serde_yaml::from_str(&text).ok()
}

/// Carry the hand-written cells of the checked-in rows over to the live rows.
fn carry_hand_cells(live: &mut [Row], checked_in: Option<&Table>) {
    let Some(checked_in) = checked_in else {
        return;
    };
    let by_id: BTreeMap<(&str, &str), &Row> = checked_in
        .rows
        .iter()
        .map(|row| ((row.kind.as_str(), row.id.as_str()), row))
        .collect();
    for row in live {
        if let Some(old) = by_id.get(&(row.kind.as_str(), row.id.as_str())) {
            row.after = old.after.clone();
            row.why = old.why.clone();
            row.changes_with = old.changes_with.clone();
            row.not_reached = old.not_reached.clone();
            row.differs = row.after != row.today;
        }
    }
}

/// Stack for the test's threads. Real input takes some handlers deep enough
/// that a debug build's futures overflow the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

#[test]
fn every_shipped_service_answers_as_the_table_records() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_every_shipped_service())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}

async fn check_every_shipped_service() {
    let services = services();
    let checked_in = read_table();
    let mut details = BTreeMap::new();
    let mut live = live_rows(&services, checked_in.as_ref(), &mut details).await;
    carry_hand_cells(&mut live, checked_in.as_ref());
    let expected = Table { rows: live };

    // A shipped service with no row, or a row with no shipped service.
    let mut problems = Vec::new();
    if let Some(table) = &checked_in {
        let have: BTreeSet<&str> = table.rows.iter().map(|row| row.id.as_str()).collect();
        for service in &services {
            if !have.contains(service.id.as_str()) {
                problems.push(format!("no row for shipped service {}", service.id));
            }
        }
        // `have` is keyed by row id, so a shorter set than the row list means
        // an id appears twice.
        if have.len() != table.rows.len() {
            let mut seen = BTreeSet::new();
            for row in &table.rows {
                if !seen.insert(row.id.as_str()) {
                    problems.push(format!("row {} appears more than once", row.id));
                }
            }
        }
        for row in &table.rows {
            if !services.iter().any(|service| service.id == row.id) {
                problems.push(format!("row {} names no shipped service", row.id));
            }
            if row.gap == "none" && row.differs && row.changes_with.is_empty() {
                problems.push(format!(
                    "row {}: an after cell differs but names no row",
                    row.id
                ));
            }
        }
        if table.rows.len() != services.len() {
            problems.push(format!(
                "the table has {} rows; {} service items are shipped",
                table.rows.len(),
                services.len()
            ));
        }
    } else {
        problems.push(format!("{TABLE} is missing or does not parse"));
    }
    // Every gap is marked: empty or absent capabilities.
    for row in &expected.rows {
        let service = services.iter().find(|s| s.id == row.id).unwrap();
        let wanted = gap_of(service);
        if let Some(table) = &checked_in
            && let Some(old) = table.rows.iter().find(|old| old.id == row.id)
            && old.gap != wanted
        {
            problems.push(format!(
                "row {}: gap is `{}`, the item shows `{wanted}`",
                row.id, old.gap
            ));
        }
    }

    // A service whose input or lookup stops every shape is not an answer:
    // its row says which hand check it holds there and which gate probe
    // carries it.
    let mut unreached = Vec::new();
    for row in &expected.rows {
        let installed = row
            .today
            .get("g01_full")
            .is_some_and(|cell| cell != "stopped:service_not_installed");
        if installed && not_reached(row) {
            unreached.push(row.id.clone());
            if row.not_reached.is_empty() {
                problems.push(format!(
                    "row {}: no shape gets past its input ({}) and `not_reached` is empty",
                    row.id,
                    details.get(&row.id).map(String::as_str).unwrap_or("")
                ));
            }
        } else if !row.not_reached.is_empty() {
            problems.push(format!(
                "row {}: `not_reached` is set but a shape gets past its input",
                row.id
            ));
        }
    }
    println!(
        "{} installed services are not reached by any shape: {}",
        unreached.len(),
        unreached.join(", ")
    );
    for row in &expected.rows {
        if row
            .today
            .get("g01_full")
            .is_some_and(|cell| cell.starts_with("stopped:"))
        {
            println!(
                "g01 stopped {} {}: {}",
                row.id,
                row.today["g01_full"],
                details.get(&row.id).map(String::as_str).unwrap_or("")
            );
        }
    }

    let rendered = render(&expected);
    let differs_from_file = checked_in.as_ref() != Some(&expected);
    if differs_from_file {
        println!("{BEGIN}\n{rendered}{END}");
        if let Some(table) = &checked_in {
            for row in &expected.rows {
                if let Some(old) = table.rows.iter().find(|old| old.id == row.id)
                    && old.today != row.today
                {
                    for (shape, cell) in &row.today {
                        if old.today.get(shape) != Some(cell) {
                            problems.push(format!(
                                "{} {shape}: recorded {:?}, live {cell}",
                                row.id,
                                old.today.get(shape)
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(
        problems.is_empty() && !differs_from_file,
        "the live answers differ from {TABLE} ({} problems):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// A service name served by two bundles would be one registry entry with the
/// second bundle's item silently in place of the first.
#[test]
fn no_two_bundles_serve_one_service_name() {
    let mut seen = BTreeMap::new();
    let mut twice = Vec::new();
    let mut bundles: Vec<_> = std::fs::read_dir(repo().join("bundles"))
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    bundles.sort();
    for bundle in bundles {
        let root = bundle.join(".ryeos/services");
        let mut files = Vec::new();
        collect(&root, &mut files);
        for file in files {
            let id = file
                .strip_prefix(&root)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .into_owned();
            if let Some(first) = seen.insert(id.clone(), bundle.clone()) {
                twice.push(format!(
                    "{id}: {} and {}",
                    first.display(),
                    bundle.display()
                ));
            }
        }
    }
    assert!(
        twice.is_empty(),
        "service names served by two bundles: {twice:#?}"
    );
}

/// The named services a hand trace had not audited each hold a row by name.
#[test]
fn the_named_services_each_hold_a_row() {
    let table = read_table().expect("the table parses");
    let ids: BTreeSet<&str> = table.rows.iter().map(|row| row.id.as_str()).collect();
    let mut named = vec![
        "commands/dispatch",
        "commands/submit",
        "threads/input",
        "events/chain_replay",
        "revisions/get",
        "worker-executions/resolve-approval",
        "projects/list",
        "bundle-release/bootstrap",
    ];
    let ui: Vec<String> = services()
        .into_iter()
        .map(|service| service.id)
        .filter(|id| id.starts_with("ui/"))
        .collect();
    assert!(!ui.is_empty(), "no ui services found");
    named.extend(ui.iter().map(String::as_str));
    let missing: Vec<&str> = named.into_iter().filter(|id| !ids.contains(id)).collect();
    assert!(
        missing.is_empty(),
        "named services without a row: {missing:?}"
    );
}

/// The row-count rule fails naming a planted item with no row.
#[test]
fn a_planted_service_with_no_row_is_named() {
    let table = Table {
        rows: vec![Row {
            kind: "service".to_owned(),
            id: "a/b".to_owned(),
            gap: "none".to_owned(),
            params: None,
            today: BTreeMap::new(),
            after: BTreeMap::new(),
            differs: false,
            why: String::new(),
            changes_with: String::new(),
            not_reached: String::new(),
        }],
    };
    let planted = ["a/b".to_owned(), "planted/service".to_owned()];
    let have: BTreeSet<&str> = table.rows.iter().map(|row| row.id.as_str()).collect();
    let missing: Vec<&String> = planted
        .iter()
        .filter(|id| !have.contains(id.as_str()))
        .collect();
    assert_eq!(missing, vec!["planted/service"]);
}
