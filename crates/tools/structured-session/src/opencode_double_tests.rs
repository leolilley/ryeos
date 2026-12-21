//! The shipped OpenCode profile and schemas against the test double the
//! daemon's OpenCode session test serves, run without isolation. A command
//! that fails here fails with the bridge's own error text, which the isolated
//! lane cannot show.

use super::*;

const DOUBLE: &str = include_str!("../../../bin/daemon/tests/opencode_server_double.py");
const SESSION_ID: &str = "ses_double00000000000000000001";

fn opencode_profile() -> StructuredSessionProfile {
    let mut profile: StructuredSessionProfile = serde_json::from_str(include_str!(
        "../../../../bundles/opencode/.ryeos/workers/opencode/lib/hosted/structured-session.profile.json"
    ))
    .expect("production OpenCode profile decodes");
    profile.workload_args = vec![
        "-c".to_owned(),
        DOUBLE.replace("@@SESSION_ID@@", SESSION_ID),
    ];
    profile
}

fn opencode_schemas() -> HashMap<String, Value> {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/opencode/.ryeos/workers/opencode/lib/hosted/schema");
    std::fs::read_dir(directory)
        .expect("OpenCode schema directory")
        .map(|entry| {
            let path = entry.expect("schema entry").path();
            let name = format!(
                "schema/{}",
                path.file_name().and_then(|name| name.to_str()).unwrap()
            );
            let value = serde_json::from_slice(&std::fs::read(&path).expect("schema bytes"))
                .expect("schema is JSON");
            (name, value)
        })
        .collect()
}

fn start_with(without_cwd: bool) -> std::result::Result<Value, String> {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    std::fs::write(home.join("opencode.json"), b"{}").unwrap();
    let events = Arc::new(Mutex::new(EventQueue::default()));
    let (_control_sender, controls) = sync_channel(1);
    let (result_sender, _results) = sync_channel(1);
    let mut lifecycle = BridgeLifecycle::default();
    let environment = BTreeMap::from([("OPENCODE_CONFIG_CONTENT".to_owned(), "{}".to_owned())]);
    let mut workload = StructuredWorkload::start(
        &mut lifecycle,
        "/usr/bin/python3",
        root.path().to_str().unwrap(),
        home.to_str().unwrap(),
        {
            let mut profile = opencode_profile();
            if without_cwd {
                for route in &mut profile.routes {
                    route.workspace_fields.clear();
                }
            }
            profile
        },
        "session".to_owned(),
        HashSet::from([
            RouteEffectClass::SessionMutation,
            RouteEffectClass::ExternalEffect,
            RouteEffectClass::PureRead,
        ]),
        opencode_schemas(),
        Arc::clone(&events),
        controls,
        result_sender,
        "python3",
        None,
        &environment,
        Vec::new(),
    )
    .unwrap_or_else(|error| panic!("the bridge did not start the double: {error:#}"));
    let workspace = root.path().to_str().unwrap().to_owned();
    let started = workload
        .handle(json!({"route_id":"session.start","payload":{}}), &workspace)
        .map_err(|error| format!("{error:#}"));
    if started.is_ok() {
        assert_eq!(workload.bound_session_id.as_deref(), Some(SESSION_ID));
    }
    assert!(
        lifecycle
            .shutdown_until(MonotonicDeadline::after(BRIDGE_EXIT_GRACE))
            .settled()
    );
    started
}

#[test]
fn the_shipped_session_start_names_a_field_its_own_schema_refuses() {
    let refused = start_with(false).expect_err("the shipped start is refused");
    assert!(refused.contains("schema_violation"), "{refused}");
}

#[test]
fn without_that_field_the_double_answers_start_and_persist() {
    let started = start_with(true).unwrap_or_else(|error| panic!("start was refused: {error}"));
    assert_eq!(
        started["response"]["result"]["id"], SESSION_ID,
        "{started:#}"
    );
}
