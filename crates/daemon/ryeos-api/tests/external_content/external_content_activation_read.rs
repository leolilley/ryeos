use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::handlers::external_content_activation::{
    ACTIVATION_UNKNOWN_CODE, Request, handle, read_activation,
};
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::{HandlerError, extract_handler_error};
use ryeos_app::managed_external_content_operation::{
    AcquisitionMode, MANAGED_ACTIVATION_OPERATION, ManagedActivationJobOperation,
};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_state::objects::{
    EXTERNAL_CONTENT_ACTIVATION_HEAD_NAMESPACE, EXTERNAL_CONTENT_MANIFEST_KIND,
    ExternalContentActivationComponentReceipt, ExternalContentActivationReceipt,
    ExternalContentBinding, ExternalContentConsumerAuthority,
};

const CAP: &str = "ryeos.execute.service.external-content/activation";
const CONSUMER_REF: &str = "tool:fixture/consumer";

struct Planted {
    job_id: String,
    activation_id: String,
    receipt_hash: String,
    binding_hash: String,
    manifest_hash: String,
}

fn context(owner: String, caps: Vec<String>) -> HandlerContext {
    HandlerContext::new_with_authority(
        owner,
        caps,
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(format!("site:{}", "b".repeat(64))),
    )
}

fn job_request(job_id: &str) -> Request {
    Request {
        job_id: Some(job_id.to_owned()),
        activation_id: None,
    }
}

fn activation_request(activation_id: &str) -> Request {
    Request {
        job_id: None,
        activation_id: Some(activation_id.to_owned()),
    }
}

/// A completed activation as the node records one: a durable job whose
/// operation names the activation, the binding object, and the receipt under
/// the activation head.
fn plant_activation(state: &ryeos_app::state::AppState, program_digest: &str) -> Planted {
    let node = state.identity.fingerprint().to_owned();
    let publisher = "c".repeat(64);
    let activation_id = ExternalContentActivationReceipt::derive_activation_id(
        program_digest,
        CONSUMER_REF,
        &publisher,
    )
    .unwrap();
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_shared_guard().unwrap();
    let cas = authority.cas_store().unwrap();
    let manifest_hash = "e".repeat(64);
    let binding = ExternalContentBinding::active(
        manifest_hash.clone(),
        EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
        ExternalContentConsumerAuthority::installed_bundle(
            CONSUMER_REF.to_owned(),
            publisher.clone(),
        )
        .unwrap(),
        node.clone(),
        "a".repeat(64),
        "f".repeat(64),
    )
    .unwrap();
    let binding_hash = cas.put_object(&binding.to_value().unwrap()).unwrap().hash;
    let receipt = ExternalContentActivationReceipt::new(
        "config:fixture/activation".to_owned(),
        program_digest.to_owned(),
        CONSUMER_REF.to_owned(),
        publisher.clone(),
        node,
        "d".repeat(64),
        vec![ExternalContentActivationComponentReceipt {
            id: "tree".to_owned(),
            binding_hash: binding_hash.clone(),
        }],
        "a".repeat(64),
    )
    .unwrap();
    let receipt_hash = cas.put_object(&receipt.to_value().unwrap()).unwrap().hash;
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    state
        .state_store
        .with_state_db(|db| {
            db.advance_generic_head_ref(
                EXTERNAL_CONTENT_ACTIVATION_HEAD_NAMESPACE,
                &activation_id,
                &receipt_hash,
                None,
                &signer,
                &guard,
            )
        })
        .unwrap();
    let operation = ManagedActivationJobOperation {
        operation_type: MANAGED_ACTIVATION_OPERATION.to_owned(),
        schema: "ryeos.external_content_activation_operation.v3".to_owned(),
        activation_ref: "config:fixture/activation".to_owned(),
        activation_program_digest: program_digest.to_owned(),
        activation_id: activation_id.clone(),
        consumer_ref: CONSUMER_REF.to_owned(),
        publisher_fingerprint: publisher,
        operator_fingerprint: "a".repeat(64),
        operator_authority_digest: "f".repeat(64),
        policy_digest: "d".repeat(64),
        acquisition_mode: AcquisitionMode::Online,
        offline_archive_root: None,
        offline_archive_root_authority_digest: None,
    };
    let job_id = format!("external-activation:{}", "9".repeat(64));
    state
        .state_store
        .with_state_db(|db| {
            db.create_sync_job(&ryeos_state::NewSyncJob {
                project_identity: None,
                job_id: job_id.clone(),
                operation_type: MANAGED_ACTIVATION_OPERATION.to_owned(),
                operation: operation.to_value().unwrap(),
                peer: None,
                roots: Vec::new(),
                heads: Vec::new(),
                max_attempts: 2,
            })
        })
        .unwrap();
    Planted {
        job_id,
        activation_id,
        receipt_hash,
        binding_hash,
        manifest_hash,
    }
}

fn refusal(error: &anyhow::Error) -> (String, u16) {
    match extract_handler_error(error) {
        Some(HandlerError::Structured { code, status, .. }) => (code, status),
        other => panic!("not a typed refusal: {other:?}: {error:#}"),
    }
}

#[tokio::test]
async fn a_non_operator_gets_the_same_refusal_for_an_existing_and_an_unknown_id() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let planted = plant_activation(&state, &"1".repeat(64));
    let state = Arc::new(state);
    let stranger = format!("fp:{}", "7".repeat(64));
    for caps in [vec![CAP.to_owned()], Vec::new()] {
        let mut answers = Vec::new();
        for request in [
            job_request(&planted.job_id),
            job_request(&format!("external-activation:{}", "8".repeat(64))),
            activation_request(&planted.activation_id),
            activation_request(&"6".repeat(64)),
        ] {
            let error = handle(
                request,
                context(stranger.clone(), caps.clone()),
                state.clone(),
            )
            .await
            .expect_err("a key that does not speak for the operator is refused");
            answers.push(format!("{error:#}"));
        }
        assert!(
            answers.windows(2).all(|pair| pair[0] == pair[1]),
            "caps {caps:?}: refusals differ: {answers:#?}"
        );
    }
}

#[tokio::test]
async fn the_operator_reads_one_activation_by_job_id_and_by_activation_id() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let planted = plant_activation(&state, &"1".repeat(64));
    let node = state.identity.fingerprint().to_owned();

    let by_job = read_activation(&state.state_store, &node, &job_request(&planted.job_id)).unwrap();
    let by_activation = read_activation(
        &state.state_store,
        &node,
        &activation_request(&planted.activation_id),
    )
    .unwrap();

    assert_eq!(by_job.activation_id, planted.activation_id);
    let job = by_job.job.as_ref().expect("a job-id read reports the job");
    assert_eq!(job.job_id, planted.job_id);
    assert!(by_activation.job.is_none());
    assert_eq!(by_job.receipt, by_activation.receipt);
    let receipt = by_job.receipt.expect("the activation completed");
    assert_eq!(receipt.receipt_hash, planted.receipt_hash);
    assert_eq!(receipt.node_fingerprint, node);
    assert_eq!(receipt.bindings.len(), 1);
    let binding = &receipt.bindings[0];
    assert_eq!(binding.component_id, "tree");
    assert_eq!(binding.binding_hash, planted.binding_hash);
    assert_eq!(binding.manifest_hash, planted.manifest_hash);
    assert_eq!(binding.manifest_kind, EXTERNAL_CONTENT_MANIFEST_KIND);
    assert_eq!(binding.consumer["consumer_ref"], CONSUMER_REF);
}

#[tokio::test]
async fn an_unknown_id_is_a_typed_not_found_and_the_request_names_exactly_one_id() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let node = state.identity.fingerprint().to_owned();
    for request in [
        job_request(&format!("external-activation:{}", "8".repeat(64))),
        activation_request(&"6".repeat(64)),
    ] {
        let error = read_activation(&state.state_store, &node, &request).unwrap_err();
        assert_eq!(refusal(&error), (ACTIVATION_UNKNOWN_CODE.to_owned(), 404));
    }
    for request in [
        Request {
            job_id: Some("a".to_owned()),
            activation_id: Some("b".to_owned()),
        },
        Request {
            job_id: None,
            activation_id: None,
        },
    ] {
        let error = read_activation(&state.state_store, &node, &request).unwrap_err();
        assert!(
            matches!(
                extract_handler_error(&error),
                Some(HandlerError::BadRequest(_))
            ),
            "{error:#}"
        );
    }
}

#[tokio::test]
async fn a_head_whose_receipt_names_another_activation_fails_closed() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let planted = plant_activation(&state, &"1".repeat(64));
    let node = state.identity.fingerprint().to_owned();
    // Point another activation's head at the planted receipt.
    let other = "5".repeat(64);
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_shared_guard().unwrap();
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    state
        .state_store
        .with_state_db(|db| {
            db.advance_generic_head_ref(
                EXTERNAL_CONTENT_ACTIVATION_HEAD_NAMESPACE,
                &other,
                &planted.receipt_hash,
                None,
                &signer,
                &guard,
            )
        })
        .unwrap();
    drop(guard);

    let error =
        read_activation(&state.state_store, &node, &activation_request(&other)).unwrap_err();
    assert!(
        extract_handler_error(&error).is_none(),
        "a planted head is not answered as a typed refusal: {error:#}"
    );
    assert!(
        format!("{error:#}").contains("is for another activation"),
        "{error:#}"
    );
}

#[test]
fn cli_descriptor_binds_either_id_to_the_activation_service() {
    let command: ryeos_runtime::CommandDef = serde_yaml::from_str(include_str!(
        "../../../../../bundles/core/.ryeos/node/commands/external-content-activation.yaml"
    ))
    .unwrap();
    let service: serde_json::Value = serde_yaml::from_str(include_str!(
        "../../../../../bundles/core/.ryeos/services/external-content/activation.yaml"
    ))
    .unwrap();
    assert_eq!(service["endpoint"], "external-content.activation");
    assert_eq!(service["required_caps"][0], CAP);
    // A read writes nothing, so it records no thread of its own.
    assert_eq!(service["record_thread"], false);
    assert!(
        ryeos_api::registry::build_service_registry()
            .get("external-content.activation")
            .is_some(),
        "the activation read service is registered"
    );
    let by_job = ryeos_runtime::arg_binder::bind_argv_with_command(
        &["--job-id".to_owned(), "external-activation:x".to_owned()],
        Some(&command),
    )
    .unwrap();
    assert_eq!(
        by_job,
        serde_json::json!({"job_id": "external-activation:x"})
    );
    let by_activation = ryeos_runtime::arg_binder::bind_argv_with_command(
        &["--activation-id".to_owned(), "a".repeat(64)],
        Some(&command),
    )
    .unwrap();
    assert_eq!(
        by_activation,
        serde_json::json!({"activation_id": "a".repeat(64)})
    );
}
