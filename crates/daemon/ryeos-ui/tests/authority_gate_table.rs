//! The authority gate table: every call site of a caller check in the
//! workspace's product code, and what each check answers for every planted
//! grant shape, recorded in `authority_gate_table.yaml`.
//!
//! A site row names its file, the function that encloses the call, the check
//! called and its callee. A probe row holds one callee's answers: the probe
//! calls the check directly, once per shape, with the caller the node's own
//! signed-request verifier admits for that shape's signed request, so the
//! answers are the check's own and not a service's. A callee that decides
//! what the holder of some other credential may do has one cell per case of
//! that credential instead. A callee that reads no caller identity and no
//! credential holds a `none` reason and no cells.
//!
//! The test fails when a found site has no row, when a row's site is gone,
//! when a site's callee has no probe row, and when a probe answers otherwise
//! than its `today` cells. It then prints the whole file as it would be,
//! between two marker lines. Hand-written cells (`callee` where the call text
//! does not name it, `after`, `why`, `changes_with`, `none`) are carried over.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use ryeos_api::route_error::RouteDispatchError;
use ryeos_api::routes::invocation::{
    CompiledRouteInvocation, RouteInvocationContext, RouteInvocationResult,
};
use ryeos_api::routes::invokers::ryeos_signed_invocation::CompiledRyeosSignedVerifier;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[path = "authority_tables/more_probes.rs"]
mod more_probes;
#[path = "authority_tables/shapes.rs"]
mod shapes;
#[path = "authority_tables/walker.rs"]
mod walker;
use shapes::{ORIGIN_SITE, Planted, SHAPES, fingerprint, plant_grants, planted_node, repo};

const TABLE: &str = "tests/authority_gate_table.yaml";
const BEGIN: &str = "----- BEGIN authority_gate_table.yaml -----";
const END: &str = "----- END authority_gate_table.yaml -----";
/// The one capability every planted grant of shape g02 holds for the probes.
const PROBE_CAP: &str = "ryeos.execute.service.gate-table/probe";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Probe {
    callee: String,
    /// Where the probe runs: this test, or the test in the callee's own crate
    /// that reads this row.
    probe: String,
    /// What the probe holds fixed (the owner compared with, the capability
    /// required, the cases).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    setup: String,
    /// Hand-written, for a callee that reads no caller identity and no
    /// credential: why it has no cells.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    none: String,
    #[serde(default)]
    today: BTreeMap<String, String>,
    #[serde(default)]
    after: BTreeMap<String, String>,
    #[serde(default)]
    differs: bool,
    #[serde(default)]
    why: String,
    #[serde(default)]
    changes_with: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SiteRow {
    file: String,
    function: String,
    term: String,
    calls: usize,
    callee: String,
    #[serde(default)]
    changes_with: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Table {
    probes: Vec<Probe>,
    sites: Vec<SiteRow>,
}

/// The callee of a site. A refusal code's literal names the function that
/// refuses with it, by its file's module; a keyless route names no check.
fn callee_for(file: &str, function: &str, term: &str) -> Option<String> {
    if walker::LITERAL_TERMS.contains(&term) {
        let module = Path::new(file).file_stem()?.to_string_lossy().into_owned();
        return Some(format!("{module}::{function}"));
    }
    if term == walker::ROUTE_TERM {
        return Some(ROUTE_CALLEE.to_owned());
    }
    callee_of(term).map(str::to_owned)
}

/// The probe row of the keyless routes.
const ROUTE_CALLEE: &str = "route auth: none";

/// The callee a term names when the call text alone says which it is.
fn callee_of(term: &str) -> Option<&'static str> {
    Some(match term {
        "require_admitted_operator(" => "operator_authority::require_admitted_operator",
        "require_admitted_operator_or_this_node(" => {
            "operator_authority::require_admitted_operator_or_this_node"
        }
        "require_local_configured_operator(" => {
            "operator_authority::require_local_configured_operator"
        }
        "ctx.require_owner(" => "HandlerContext::require_owner",
        "ctx.is_owner(" | "caller.is_owner(" => "HandlerContext::is_owner",
        "speaks_for(" | "speaks_for_in(" => "TrustStore::speaks_for",
        "operator_authorized(" => "offline_operation::HandlerContext::operator_authorized",
        "capability_refusal(" => "compiled_binding::capability_refusal",
        "require_operator_key_for_node_files(" => {
            "lifecycle_commands::require_operator_key_for_node_files"
        }
        "admit_signer(" => "offline_operation::envelope::admit_signer",
        "AuthorizationPolicy::Public" => "AuthorizationPolicy::Public",
        "running_class_enforces_member_tools(" => {
            "membership_judgement::running_class_enforces_member_tools"
        }
        "refuse_member_launch_capability(" => {
            "membership_judgement::refuse_member_launch_capability"
        }
        "member_class_and_ceiling(" => "membership_judgement::member_class_and_ceiling",
        "judge_membership(" => "membership_judgement::judge_membership",
        "admit_member_launch(" => "membership_judgement::admit_member_launch",
        "delegated_capabilities(" => "membership_judgement::delegated_capabilities",
        "admit_member_launch_inputs(" => "membership_judgement::admit_member_launch_inputs",
        "admit_member_callback_start(" => "membership_judgement::admit_member_callback_start",
        "member_ceilings_hold(" => "self_enrol::member_ceilings_hold",
        "service_gate::judge(" => "service_gate::judge",
        _ => return None,
    })
}

/// The callees probed here, in table order.
const PROBED_HERE: [&str; 9] = [
    "operator_authority::require_admitted_operator",
    "operator_authority::require_admitted_operator_or_this_node",
    "operator_authority::require_local_configured_operator",
    "HandlerContext::require_owner",
    "HandlerContext::is_owner",
    "TrustStore::speaks_for",
    "Authorizer::authorize",
    "compiled_binding::capability_refusal",
    "CallbackRuntimeMethodSurface::authorize",
];
const HERE: &str = "crates/daemon/ryeos-ui/tests/authority_gate_table.rs";

/// Every callee probed here: [`PROBED_HERE`], then the per-shape and
/// per-case probes of `more_probes`.
fn probed_here() -> Vec<&'static str> {
    PROBED_HERE
        .iter()
        .chain(&more_probes::PER_SHAPE)
        .chain(&more_probes::PER_CASE)
        .copied()
        .collect()
}

fn refusal_code(error: &anyhow::Error) -> String {
    let handler = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<HandlerError>());
    match handler {
        Some(HandlerError::Structured { code, .. }) => code.clone(),
        Some(HandlerError::NotFound) => "not_found".to_owned(),
        Some(HandlerError::Forbidden(_)) => "forbidden".to_owned(),
        Some(HandlerError::BadRequest(_)) => "bad_request".to_owned(),
        Some(HandlerError::Conflict(_)) => "conflict".to_owned(),
        Some(HandlerError::Internal(_)) => "internal".to_owned(),
        None => "untyped".to_owned(),
    }
}

fn cell<T>(result: anyhow::Result<T>) -> String {
    match result {
        Ok(_) => "admit".to_owned(),
        Err(error) => format!("refuse:{}", refusal_code(&error)),
    }
}

fn handler_cell(result: Result<(), HandlerError>) -> String {
    cell(result.map_err(anyhow::Error::new))
}

fn bool_cell(admitted: bool) -> String {
    if admitted { "admit" } else { "refuse:false" }.to_owned()
}

/// The caller the node's signed-request verifier admits for one shape, or
/// the refusal that stops the request before any check (a `before:` cell).
async fn shape_context(
    state: &AppState,
    signer: Option<&lillux::crypto::Ed25519SigningKey>,
    forwarder: Option<&lillux::crypto::Ed25519SigningKey>,
) -> Result<HandlerContext, String> {
    let audience = state.identity.principal_id();
    let body = if forwarder.is_some() {
        serde_json::to_vec(&json!({ "required_origin_site_id": ORIGIN_SITE })).unwrap()
    } else {
        b"{}".to_vec()
    };
    let mut pairs = Vec::new();
    if let Some(key) = signer {
        pairs = ryeos_api::test_support::signed_request_headers(
            key, &audience, "POST", "/execute", &body,
        );
        if let Some(forwarder) = forwarder {
            let proof = ryeos_api::test_support::forwarding_proof_headers(
                &pairs,
                forwarder,
                ORIGIN_SITE,
                &audience,
                "POST",
                "/execute",
                &body,
            );
            pairs.extend(proof);
        }
    }
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(&value).unwrap(),
        );
    }
    let context = RouteInvocationContext {
        route_id: "gate-table".into(),
        method: Method::POST,
        uri: Uri::from_static("/execute"),
        captures: BTreeMap::new(),
        headers,
        body_raw: body,
        input: serde_json::Value::Null,
        principal: None,
        workspace_lifeline: None,
        launch_timings: None,
        state: state.clone(),
        publication: None,
        webhook_dedupe: std::sync::Arc::new(
            ryeos_api::routes::webhook_dedupe::WebhookDedupeStore::new(),
        ),
        arrival: Default::default(),
    };
    match CompiledRyeosSignedVerifier.invoke(context).await {
        Ok(RouteInvocationResult::Principal(principal)) => Ok(principal.handler_context()),
        Ok(_) => Err("before:not_a_principal".to_owned()),
        Err(RouteDispatchError::Structured { code, .. }) => Err(format!("before:{code}")),
        Err(RouteDispatchError::Unauthorized) => Err("before:status_401".to_owned()),
        Err(other) => Err(format!("before:{}", short(&format!("{other:?}")))),
    }
}

fn short(text: &str) -> String {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// One shape's answers from every probe run here, keyed by callee.
fn probe_shape(
    state: &AppState,
    context: &HandlerContext,
    operator_key: &str,
) -> BTreeMap<&'static str, String> {
    use ryeos_app::operator_authority as authority;
    use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
    let owner = ryeos_app::project_owner::owner_principal(state, operator_key);
    let speaks = match &owner {
        Ok(owner) => bool_cell(ryeos_app::project_owner::speaks_for(
            state,
            &context.fingerprint,
            owner,
        )),
        Err(error) => format!("probe_failed:{}", short(&error.to_string())),
    };
    BTreeMap::from([
        (
            PROBED_HERE[0],
            cell(authority::require_admitted_operator(state, context)),
        ),
        (
            PROBED_HERE[1],
            cell(authority::require_admitted_operator_or_this_node(
                state, context,
            )),
        ),
        (
            PROBED_HERE[2],
            cell(authority::require_local_configured_operator(state, context)),
        ),
        (
            PROBED_HERE[3],
            handler_cell(context.require_owner(&state.engine.trust_store, owner.as_ref().ok())),
        ),
        (
            PROBED_HERE[4],
            bool_cell(context.is_owner(&state.engine.trust_store, owner.as_ref().ok())),
        ),
        (PROBED_HERE[5], speaks),
        (
            PROBED_HERE[6],
            cell(
                Authorizer::new()
                    .authorize(&context.scopes, &AuthorizationPolicy::require(PROBE_CAP))
                    .map_err(anyhow::Error::new),
            ),
        ),
        (
            PROBED_HERE[7],
            if ryeos_ui::compiled_binding::missing_capabilities(
                &context.scopes,
                &[PROBE_CAP.to_owned()],
            )
            .is_empty()
            {
                "admit".to_owned()
            } else {
                "refuse:capability_required".to_owned()
            },
        ),
    ])
}

/// The callback surface's cases: a token's method list decides which
/// runtime methods its holder may call.
fn callback_cases() -> BTreeMap<String, String> {
    use ryeos_app::callback_token::CallbackRuntimeMethodSurface as Surface;
    let exact = Surface::exact(vec!["runtime.gate_table_probe".to_owned()]).unwrap();
    BTreeMap::from([
        (
            "exact_listed_method".to_owned(),
            cell(exact.authorize("runtime.gate_table_probe")),
        ),
        (
            "exact_unlisted_method".to_owned(),
            cell(exact.authorize("runtime.gate_table_other")),
        ),
        (
            "complete_protocol_any_method".to_owned(),
            cell(Surface::complete_runtime_protocol().authorize("runtime.gate_table_other")),
        ),
        (
            "scoped_producer_unlisted_method".to_owned(),
            cell(Surface::qualification_scoped_producer().authorize("runtime.gate_table_other")),
        ),
        (
            "remote_consumer_unlisted_method".to_owned(),
            cell(Surface::qualification_remote_consumer().authorize("runtime.gate_table_other")),
        ),
    ])
}

fn setup_of(callee: &str) -> &'static str {
    if let Some(setup) = more_probes::setup_of(callee) {
        return setup;
    }
    match callee {
        "HandlerContext::require_owner" | "HandlerContext::is_owner" => {
            "owner: the identity the operator's key acts for"
        }
        "TrustStore::speaks_for" => {
            "owner: the principal the operator's key belongs to; key: the caller's"
        }
        "compiled_binding::capability_refusal" => {
            "required: the probe capability; the check refuses exactly when \
             compiled_binding::missing_capabilities names one"
        }
        "Authorizer::authorize" => {
            "policy: require ryeos.execute.service.gate-table/probe, which shapes g02 and on hold"
        }
        "CallbackRuntimeMethodSurface::authorize" => {
            "cases: a token's method surface and the runtime method asked for"
        }
        _ => "",
    }
}

/// The live probe rows for every callee probed here.
async fn live_probes() -> Vec<Probe> {
    let Planted {
        _tmp,
        _owner,
        state,
        keys,
        operator_id: _,
    } = planted_node(&[PROBE_CAP]);
    plant_grants(&state, &keys, &[PROBE_CAP.to_owned()]);
    let operator_key = format!("fp:{}", fingerprint(&keys.operator));
    let mut cells: BTreeMap<&'static str, BTreeMap<String, String>> = BTreeMap::new();
    for ((shape, _), signer) in SHAPES.iter().zip(shapes::signers(&keys)) {
        let forwarder = (*shape == "g06_remote_principal").then_some(&keys.forwarder);
        let answers = match shape_context(&state, signer, forwarder).await {
            Ok(context) => {
                let mut answers = probe_shape(&state, &context, &operator_key);
                answers.extend(more_probes::per_shape(&state, &context, PROBE_CAP));
                answers
            }
            Err(before) => PROBED_HERE[..8]
                .iter()
                .chain(&more_probes::PER_SHAPE)
                .map(|callee| (*callee, before.clone()))
                .collect(),
        };
        for (callee, answer) in answers {
            cells
                .entry(callee)
                .or_default()
                .insert((*shape).to_owned(), answer);
        }
    }
    cells.insert(PROBED_HERE[8], callback_cases());
    for (callee, cases) in more_probes::per_case(&state) {
        cells.insert(callee, cases);
    }
    probed_here()
        .into_iter()
        .map(|callee| {
            let today = cells.remove(callee).unwrap_or_default();
            Probe {
                callee: callee.to_owned(),
                probe: HERE.to_owned(),
                setup: setup_of(callee).to_owned(),
                none: String::new(),
                after: today.clone(),
                today,
                differs: false,
                why: String::new(),
                changes_with: String::new(),
            }
        })
        .collect()
}

fn read_table() -> Option<Table> {
    let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(TABLE)).ok()?;
    serde_yaml::from_str(&text).ok()
}

fn header() -> String {
    "# The authority gate table: every call site of a caller check in product\n\
     # code (`sites`), and each check's own answers (`probes`). Written by\n\
     # crates/daemon/ryeos-ui/tests/authority_gate_table.rs; a site's `callee`\n\
     # where the call text does not name it, and every `after`, `why`,\n\
     # `changes_with` and `none`, are hand-written.\n\
     #\n\
     # Probe cells, per grant shape of authority_answer_table.yaml: admit;\n\
     # refuse:<code> (the check's typed refusal; untyped when it carries no\n\
     # code; false when the check answers no); before:<code> (the node's\n\
     # signed-request verifier refuses the request, so no check runs);\n\
     # not_judged (membership does not judge the caller's grant, so the check\n\
     # leaves it to the others).\n\
     # A callee that judges another credential has one cell per case.\n\
     #\n\
     # A family row that changes a check edits its rows in the same branch:\n\
     # it moves `after` into `today`, clears `changes_with`, and removes the\n\
     # site rows of the calls it deletes.\n"
        .to_owned()
}

fn render(table: &Table) -> String {
    format!("{}{}", header(), serde_yaml::to_string(table).unwrap())
}

/// Build the expected table from the found sites and the live probes,
/// carrying hand-written cells over from the checked-in table.
fn expected(
    sites: &walker::Sites,
    live: Vec<Probe>,
    checked_in: Option<&Table>,
    problems: &mut Vec<String>,
) -> Table {
    let old_sites: BTreeMap<(&str, &str, &str), &SiteRow> = checked_in
        .map(|table| {
            table
                .sites
                .iter()
                .map(|row| {
                    (
                        (row.file.as_str(), row.function.as_str(), row.term.as_str()),
                        row,
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let mut rows = Vec::new();
    for ((file, function, term), calls) in sites {
        let old = old_sites.get(&(file.as_str(), function.as_str(), term.as_str()));
        let callee = callee_for(file, function, term)
            .or_else(|| old.map(|row| row.callee.clone()))
            .unwrap_or_default();
        if checked_in.is_some() && old.is_none() {
            problems.push(format!("site {file} {function} `{term}`: no row"));
        }
        if callee.is_empty() {
            problems.push(format!(
                "site {file} {function} `{term}`: no row names its callee"
            ));
        }
        rows.push(SiteRow {
            file: file.clone(),
            function: function.clone(),
            term: term.clone(),
            calls: *calls,
            callee,
            changes_with: old.map(|row| row.changes_with.clone()).unwrap_or_default(),
        });
    }
    if let Some(table) = checked_in {
        for row in &table.sites {
            let key = (row.file.clone(), row.function.clone(), row.term.clone());
            if !sites.contains_key(&key) {
                problems.push(format!(
                    "site row {} {} `{}`: no such call any more",
                    row.file, row.function, row.term
                ));
            }
        }
    }

    // Probe rows: the live ones, then every other callee a site names, whose
    // cells its own crate's probe checks.
    let old_probe = |callee: &str| {
        checked_in.and_then(|table| table.probes.iter().find(|probe| probe.callee == callee))
    };
    let mut probes = Vec::new();
    for mut probe in live {
        if let Some(old) = old_probe(&probe.callee) {
            probe.after = old.after.clone();
            probe.why = old.why.clone();
            probe.changes_with = old.changes_with.clone();
            if probe.after.is_empty() {
                probe.after = probe.today.clone();
            }
        }
        probe.differs = probe.after != probe.today;
        probes.push(probe);
    }
    let named: BTreeSet<&str> = rows.iter().map(|row| row.callee.as_str()).collect();
    let here = probed_here();
    for callee in named {
        if callee.is_empty() || here.contains(&callee) {
            continue;
        }
        match old_probe(callee) {
            Some(old) => {
                if old.none.is_empty() && old.today.is_empty() {
                    problems.push(format!("probe {callee}: no cells and no `none` reason"));
                }
                probes.push(old.clone());
            }
            None => {
                problems.push(format!("callee {callee} has no probe row"));
                probes.push(Probe {
                    callee: callee.to_owned(),
                    probe: String::new(),
                    setup: String::new(),
                    none: String::new(),
                    today: BTreeMap::new(),
                    after: BTreeMap::new(),
                    differs: false,
                    why: String::new(),
                    changes_with: String::new(),
                });
            }
        }
    }
    for probe in &probes {
        if probe.differs && probe.changes_with.is_empty() {
            problems.push(format!(
                "probe {}: an after cell differs but names no row",
                probe.callee
            ));
        }
    }
    Table {
        probes,
        sites: rows,
    }
}

#[test]
fn every_gate_site_has_a_row_and_every_check_answers_as_recorded() {
    ryeos_engine::skip_without_live_bundles!();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(check_every_gate_site());
}

async fn check_every_gate_site() {
    let sites = walker::gate_sites(&repo());
    let checked_in = read_table();
    let mut problems = Vec::new();
    if checked_in.is_none() {
        problems.push(format!("{TABLE} is missing or does not parse"));
    }
    let live = live_probes().await;
    let table = expected(&sites, live, checked_in.as_ref(), &mut problems);
    if let Some(old) = &checked_in {
        for probe in &table.probes {
            if let Some(recorded) = old.probes.iter().find(|row| row.callee == probe.callee)
                && recorded.today != probe.today
            {
                for (case, answer) in &probe.today {
                    if recorded.today.get(case) != Some(answer) {
                        problems.push(format!(
                            "{} {case}: recorded {:?}, live {answer}",
                            probe.callee,
                            recorded.today.get(case)
                        ));
                    }
                }
            }
        }
    }
    println!(
        "{} sites in {} rows; {} callees",
        sites.values().sum::<usize>(),
        sites.len(),
        table.probes.len()
    );
    let differs_from_file = checked_in.as_ref() != Some(&table);
    if differs_from_file {
        println!("{BEGIN}\n{}{END}", render(&table));
    }
    assert!(
        problems.is_empty() && !differs_from_file,
        "the gate table differs from {TABLE} ({} problems):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// The walker names the function that holds a call: not a doc example, not
/// a function that ended before the call, not test code; a closure's call by
/// the function holding the closure; an impl method by its type.
#[test]
fn a_planted_site_is_named_by_the_function_that_holds_it() {
    let source = r#"
/// ```
/// fn doc_example() { require_admitted_operator(state, ctx) }
/// ```
impl<'a, T: Fn() -> u8> Gate<'a> for Planted<'a, T>
where
    T: Clone,
{
    fn method(&self) -> Result<()> {
        let message = "require_local_configured_operator(state, ctx)";
        helper(message);
        require_admitted_operator(&self.state, &self.ctx)?;
        Ok(())
    }
}

pub fn outer(state: &AppState) {
    fn inner() -> char {
        '{'
    }
    let check = |ctx: &HandlerContext| require_local_configured_operator(state, ctx);
    check(&ctx);
}

#[cfg(test)]
mod tests {
    fn planted() {
        require_admitted_operator(state, ctx);
    }
}
"#;
    let found = walker::sites_in(source);
    assert_eq!(
        found,
        vec![
            ("Planted::method".to_owned(), "require_admitted_operator("),
            ("outer".to_owned(), "require_local_configured_operator("),
        ]
    );
}

/// A site in a file the table has no row for is named, so a new check
/// cannot ship unrecorded.
#[test]
fn a_planted_site_with_no_row_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("crates/planted/src/lib.rs");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(
        &file,
        "pub fn planted(state: &AppState, ctx: &HandlerContext) {\n    \
         let _ = require_admitted_operator(state, ctx);\n}\n",
    )
    .unwrap();
    let sites = walker::gate_sites(dir.path());
    let mut problems = Vec::new();
    let table = Table {
        probes: Vec::new(),
        sites: Vec::new(),
    };
    let built = expected(&sites, Vec::new(), Some(&table), &mut problems);
    assert_eq!(built.sites.len(), 1);
    assert_eq!(built.sites[0].file, "crates/planted/src/lib.rs");
    assert_eq!(built.sites[0].function, "planted");
    assert_ne!(Some(&table), Some(&built), "the table must differ");
    assert_eq!(
        problems,
        vec![
            "site crates/planted/src/lib.rs planted `require_admitted_operator(`: no row"
                .to_owned()
        ]
    );
}
