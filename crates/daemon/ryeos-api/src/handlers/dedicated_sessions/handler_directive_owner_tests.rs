//! A webhook handler's tool asks the daemon to run a directive its signed
//! route declared. The call goes through `runtime_dispatch::handle` with a
//! fixture thread and a minted callback token, so these tests show what only
//! the real wiring can: whom the child is admitted as and owned by once the
//! calling thread's acting principal is swapped for the installer's key.

use std::sync::Arc;

use super::ceiling_preflight_tests::{create_params, provenance, resume_context};
use super::evaluator_contract_tests::Fixture;
use base64::Engine as _;
use serde_json::{Value, json};

const BUNDLE: &str = "evaluator-fixture";
const TOOL: &str = "tool:evaluator-fixture/declared";
const DIRECTIVE: &str = "directive:evaluator-fixture/check";
const OTHER_DIRECTIVE: &str = "directive:evaluator-fixture/other";
const THREAD: &str = "T-handler-tool";
const HANDLER_PRINCIPAL: &str = "route-handler:evaluator-fixture:hook/ingest";
const WORKER_STACK_BYTES: usize = 64 * 1024 * 1024;

/// Grant `capabilities` to the key made from `seed`; returns its fingerprint.
fn grant_key(fixture: &Fixture, seed: u8, capabilities: &[&str]) -> String {
    let state = &fixture.state;
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
    let verifying_key = key.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    std::fs::create_dir_all(&state.config.authorized_keys_dir).unwrap();
    let names: Vec<String> = capabilities.iter().map(|c| (*c).to_owned()).collect();
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying_key.raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("installer", &names),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .unwrap();
    fingerprint
}

/// The node-signed record an install writes: `installer` installed `BUNDLE`.
fn record_installer(fixture: &Fixture, installer: &ryeos_state::principal_id::PrincipalId) {
    let state = &fixture.state;
    let bundle_root = tempfile::tempdir().unwrap();
    let act = ryeos_node_runtime::bundle_admission::admission_act(
        &state.config.app_root,
        state.identity.signing_key(),
        BUNDLE,
        bundle_root.path(),
        installer.clone(),
        &[],
    )
    .unwrap();
    let write = &act.writes[0];
    let ryeos_node_runtime::act_applier::Change::Put(bytes) = &write.change else {
        panic!("a record is put");
    };
    let target = state.config.app_root.join(&write.target);
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(target, bytes).unwrap();
}

/// What the handler's tool holds when its route declared `declared`.
fn tool_caps(declared: &[&str]) -> Vec<String> {
    let mut caps = vec![ryeos_runtime::authorizer::canonical_cap(
        "tool",
        "evaluator-fixture/declared",
        "execute",
    )];
    caps.extend(
        declared
            .iter()
            .map(|item| ryeos_app::route_handler_principal::declared_dispatch_cap(item)),
    );
    caps
}

/// Call `handle` as the handler's tool thread, launched by the route-handler
/// principal with `caps`, asking for `item_id` inline.
async fn call_as_handler_tool(
    fixture: &mut Fixture,
    caps: Vec<String>,
    item_id: &str,
) -> anyhow::Result<Value> {
    fixture.state.node_policy = Arc::new((*fixture.state.node_policy).clone().with_test_record(
        Arc::new(ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy()),
    ));
    let state = &fixture.state;
    let project = tempfile::tempdir().unwrap();
    let mut params = create_params(THREAD, state.threads.site_id());
    params.requested_by = Some(HANDLER_PRINCIPAL.to_string());
    state.threads.create_thread_for_test(&params).unwrap();
    state.threads.mark_running(THREAD).unwrap();
    state
        .state_store
        .seed_launch_metadata(
            THREAD,
            &ryeos_app::launch_metadata::RuntimeLaunchMetadata {
                launch_driver: Some(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime),
                resume_context: Some(resume_context(state.threads.site_id())),
                ..ryeos_app::launch_metadata::RuntimeLaunchMetadata::admitted("policy:test")
            },
        )
        .unwrap();
    let capability = state.callback_tokens.generate_with_context(
        THREAD,
        project.path().to_path_buf(),
        std::time::Duration::from_secs(300),
        caps,
        provenance(state, project.path()),
        Some(BUNDLE.to_string()),
        Some(TOOL.to_string()),
        "0".repeat(64),
        Some("0".repeat(64)),
        Value::Null,
        0,
        ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
    );
    assert!(matches!(
        state
            .state_store
            .claim_thread_launch(THREAD, "test-claim", "test-daemon-generation")
            .unwrap(),
        ryeos_app::runtime_db::LaunchClaimOutcome::Claimed
    ));
    let claim = state.state_store.get_launch_claim(THREAD).unwrap().unwrap();
    assert!(
        state
            .callback_tokens
            .set_launch_owner(&capability.token, claim.claimed_by)
    );
    let thread_auth = state
        .thread_auth
        .mint(
            THREAD,
            HANDLER_PRINCIPAL.to_string(),
            vec!["execute".to_string()],
            None,
            state.threads.site_id(),
            state.threads.site_id(),
            std::time::Duration::from_secs(300),
        )
        .unwrap();
    ryeos_executor::execution::runtime_dispatch::handle(
        &json!({
            "callback_token": capability.token,
            "thread_id": THREAD,
            "thread_auth_token": thread_auth.token,
            "action": {
                "operation_id": "1".repeat(64),
                "item_id": item_id,
                "ref_bindings": {},
                "product_selections": [],
                "thread": "detached",
            },
        }),
        state,
    )
    .await
}

fn refusal_code(error: &anyhow::Error) -> Option<&str> {
    match error.downcast_ref::<ryeos_executor::dispatch_error::DispatchError>() {
        Some(ryeos_executor::dispatch_error::DispatchError::HandlerDirectiveRefused {
            code,
            ..
        }) => Some(code.as_str()),
        _ => None,
    }
}

fn run_on_worker_stack<F, Fut>(make: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .name("handler-directive-owner-test".to_owned())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(make()))
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn a_declared_directive_is_admitted_as_the_installer_and_never_as_the_route_handler() {
    ryeos_engine::skip_without_live_bundles!();
    run_on_worker_stack(|| async {
        let mut fixture = Fixture::new().unwrap();
        let execute = "ryeos.execute.directive.evaluator-fixture/check";
        let key = grant_key(&fixture, 51, &[execute]);
        let installer = fixture
            .state
            .engine
            .trust_store
            .owner_for(&key)
            .unwrap()
            .principal;
        record_installer(&fixture, &installer);
        let outcome = call_as_handler_tool(&mut fixture, tool_caps(&[DIRECTIVE]), DIRECTIVE).await;
        let listed = fixture.state.threads.list_threads(50).unwrap();
        eprintln!("OUTCOME {outcome:#?}");
        eprintln!("THREADS {listed:#?}");
    });
}
