// The records reads through a real seat dispatch.
//
// A member's browser seat reads `records/get` for the capability report
// through a compiled binding and receives only the principal-tier fields the
// service item names, narrowed by the node's signed seat read policy. The same
// seat asking for any other kind is refused by that policy. A member's own
// signed key calling the service directly, with no seat behind it, is refused
// by the operator-key check, while the operator reads get, list and kinds.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::{HandlerError, extract_handler_error};
use ryeos_app::operator_authority::OPERATOR_KEY_OR_SIGNER_REQUIRED;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_ui::test_support::{
    self as test_state, TEST_SEAT_CLASS, build_test_state_with_live_bundles,
    live_member_presentation_with_surface, local_operator_context, test_member_principal,
};

const SURFACE: &str = "surface:test/seat-records";
const VIEW: &str = "view:test/seat-records";

const SCOPES: [&str; 3] = [
    "ryeos.execute.service.records/get",
    "ryeos.execute.service.records/list",
    "ryeos.execute.service.records/kinds",
];

// Text the report carries that no principal tier names.
const SECRET_REASON: &str = "never provided: sentinel-reason-text";
const SECRET_BASIS: &str = "probe sentinel-basis-text";
const SECRET_ADDRESS: &str = "10.9.8.7:8080";

/// A Surface and View of the fixture bundle that bind `records/get` with a
/// client-supplied record kind.
fn install_records_fixture(state: &AppState) {
    test_state::write_fixture_bundle_item(
        state,
        "views/test/seat-records.yaml",
        "name: seat-records\nversion: \"1.0.0\"\ndescription: Fixture view binding the signed record read with a client-supplied kind\n\nwidget: key_value\nsources:\n  default:\n    ref: service:records/get\n    params:\n      record_kind: \"@facet:selection.record_kind\"\nprojections:\n  detail:\n    - record\n",
    );
    test_state::write_fixture_bundle_item(
        state,
        "surfaces/test/seat-records.yaml",
        "name: seat-records\ntitle: Seat records\nversion: \"1.0.0\"\ndescription: Fixture Surface\n\ncapabilities:\n  sources:\n    - ryeos.execute.service.records/get\n  affordances: []\n\nsources: {}\naffordances: []\n\ntiling:\n  mode: master_stack\n  master: { side: left, arrange: vertical, ratio: 0.5, count: 1 }\n  stack: { arrange: vertical }\n  insert: end\n\ntiles: []\n\nstyle:\n  border: thin\n\nlibrary:\n  - group: Test\n    views:\n      - view:test/seat-records\n",
    );
}

/// The member class admits the fixture Surface and the records read.
fn admit_fixture_surface(state: &mut AppState) {
    ryeos_api::test_support::set_membership_classes_with_surfaces(
        state,
        &[(
            TEST_SEAT_CLASS,
            &["ryeos.fetch.item.*", "ryeos.execute.service.records/get"],
            &[SURFACE],
        )],
    );
}

/// Record a signed capability report carrying free text and addresses that no
/// principal tier names, and the node identity document that verifies it.
fn seed_capability_report(state: &AppState) {
    use lillux::process_control::{
        CapabilityEvidence, HostFacts, PERSISTENCE_DURABLE_STATE, PrivateDirectoryFacts,
        ProofSource,
    };
    use ryeos_node::capability_report::{
        DurableIdentityFacts, FloorAdmission, NodeCapabilityReport, NodeComposition, NodeExposure,
        PublicationsReport, ReportGeneration, ResumeRootIdentityGuarantee, SecretFloorReport,
    };

    let app_root = state.config.app_root.clone();
    state
        .identity
        .write_public_identity(&app_root.join(".ryeos/node/identity/public-identity.json"))
        .expect("write the node's public identity");
    let mut provided = BTreeMap::new();
    provided.insert(
        "isolation:pid_ns".to_owned(),
        CapabilityEvidence {
            source: ProofSource::Measured,
            provider: "pid_namespace_init".to_owned(),
            basis: SECRET_BASIS.to_owned(),
        },
    );
    let mut missing = BTreeMap::new();
    missing.insert(
        PERSISTENCE_DURABLE_STATE.to_owned(),
        SECRET_REASON.to_owned(),
    );
    let report = NodeCapabilityReport {
        schema: ryeos_node::capability_report::CAPABILITY_REPORT_SCHEMA.to_owned(),
        node_fingerprint: state.identity.fingerprint().to_owned(),
        daemon_digest: "sha256:abc".to_owned(),
        generated_at: "2026-12-04T00:00:00Z".to_owned(),
        generation: ReportGeneration {
            boot_id: "fixture".to_owned(),
            cgroup_enclosure: None,
        },
        subject: "node".to_owned(),
        composition: NodeComposition {
            profile: Some("hosted-node".to_owned()),
            host_class: "hosted".to_owned(),
            bundles: vec!["core".to_owned()],
            compiled_features: vec!["scheduling".to_owned()],
            policy_generation: "fixture".to_owned(),
        },
        exposure: NodeExposure::unattested(vec![SECRET_ADDRESS.to_owned()]),
        host: HostFacts::observe(0, &app_root),
        credential_home: PrivateDirectoryFacts::observe(&app_root, &app_root),
        durable_identity: DurableIdentityFacts {
            app_root: lillux::IdentityStability::ReattachStable,
            resume_root_identity: ResumeRootIdentityGuarantee::SameBoot,
        },
        in_place_roots: BTreeMap::new(),
        provided,
        missing,
        capacity: BTreeMap::new(),
        floor: FloorAdmission {
            requires: Vec::new(),
            admitted: true,
            met_by: BTreeMap::new(),
            unmet: BTreeMap::new(),
        },
        established_residency: None,
        publications: PublicationsReport::empty(1 << 30),
        secret_floor: SecretFloorReport::current(),
    };
    report
        .sign(state.identity.signing_key())
        .expect("sign the fixture report")
        .write(&app_root)
        .expect("record the fixture report");
}

async fn dispatch_get(
    state: &Arc<AppState>,
    ctx: &HandlerContext,
    producer: &ryeos_client_base::ui::UiPresentationProducer,
    coordinate: &ryeos_ui::browser_session::BindingAttachmentCoordinate,
    params: Value,
) -> anyhow::Result<Value> {
    (ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR.handler)(
        json!({
            "producer": producer,
            "binding": {
                "binding_attachment_id": coordinate.binding_attachment_id,
                "binding_generation": coordinate.binding_generation,
                "binding_digest": coordinate.binding_digest,
                "coordinate": {
                    "kind": "source",
                    "view_ref": VIEW,
                    "channel": "default"
                },
                "payload": { "kind": "source_parameters", "params": params }
            }
        }),
        ctx.clone(),
        state.clone(),
    )
    .await
}

async fn direct(
    state: &Arc<AppState>,
    endpoint: &str,
    ctx: HandlerContext,
    params: Value,
) -> Result<Value, HandlerError> {
    let registry = ryeos_api::registry::build_service_registry();
    let handler = registry
        .get(endpoint)
        .unwrap_or_else(|| panic!("{endpoint} registered"));
    handler(params, ctx, Arc::clone(state))
        .await
        .map_err(|error| extract_handler_error(&error).unwrap_or_else(|| panic!("{error:#}")))
}

fn caller(key: &str) -> HandlerContext {
    HandlerContext::new_with_authority(
        key.to_owned(),
        SCOPES.iter().map(|scope| (*scope).to_owned()).collect(),
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

#[tokio::test]
#[ignore = "requires populated handler binaries via scripts/populate-bundles.sh"]
async fn a_member_seat_reads_the_capability_report_at_principal_tier_only() {
    let (_tmp, _owner, mut state) = build_test_state_with_live_bundles();
    install_records_fixture(&state);
    admit_fixture_surface(&mut state);
    seed_capability_report(&state);
    let (_id, ctx, producer, coordinate) =
        live_member_presentation_with_surface(&state, SURFACE).await;
    let state = Arc::new(state);

    let shown = dispatch_get(
        &state,
        &ctx,
        &producer,
        &coordinate,
        json!({"record_kind": "capability_report"}),
    )
    .await
    .unwrap_or_else(|error| panic!("member seat read: {error:#}"));
    let shown = &shown["result"]["result"];
    assert_eq!(shown["schema"], "ryeos.read.records.get/v1", "{shown}");

    // What a principal is shown.
    assert_eq!(
        shown["record"]["record_kind"], "capability_report",
        "{shown}"
    );
    assert_eq!(shown["record"]["verify"]["status"], "verified", "{shown}");
    assert_eq!(
        shown["record"]["verify"]["signer_status"], "node",
        "{shown}"
    );
    assert_eq!(
        shown["record"]["body"]["composition"]["host_class"], "hosted",
        "{shown}"
    );
    assert_eq!(
        shown["record"]["collections"]["provided"][0]["name"], "isolation:pid_ns",
        "{shown}"
    );

    // What is free text or operator-only is not: the signer and verify
    // detail, any signer label or role, the node's own fingerprint and
    // listener addresses, and the reasons and probe text behind each name.
    assert!(shown["record"]["verify"].get("signer").is_none(), "{shown}");
    assert!(shown["record"]["verify"].get("detail").is_none(), "{shown}");
    if let Some(signers) = shown.get("signers").and_then(Value::as_object) {
        for (name, signer) in signers {
            assert!(signer.get("label").is_none(), "{name}: {shown}");
            assert!(signer.get("role").is_none(), "{name}: {shown}");
        }
    }
    let body = &shown["record"]["body"];
    for leaf in [
        "node_fingerprint",
        "daemon_digest",
        "exposure",
        "credential_home",
        "missing",
        "provided",
    ] {
        assert!(body.get(leaf).is_none(), "body leaks {leaf}: {shown}");
    }
    let text = serde_json::to_string(shown).unwrap();
    for gone in [
        SECRET_REASON,
        SECRET_BASIS,
        SECRET_ADDRESS,
        state.identity.fingerprint(),
    ] {
        assert!(
            !text.contains(gone),
            "member seat view leaks `{gone}`: {text}"
        );
    }
}

#[tokio::test]
#[ignore = "requires populated handler binaries via scripts/populate-bundles.sh"]
async fn a_member_seat_asking_for_another_kind_is_refused_by_the_seat_read_policy() {
    let (_tmp, _owner, mut state) = build_test_state_with_live_bundles();
    install_records_fixture(&state);
    admit_fixture_surface(&mut state);
    seed_capability_report(&state);
    let (_id, ctx, producer, coordinate) =
        live_member_presentation_with_surface(&state, SURFACE).await;
    let state = Arc::new(state);

    for kind in ["no_such_kind_anywhere", "capability_report_extra"] {
        let error = dispatch_get(
            &state,
            &ctx,
            &producer,
            &coordinate,
            json!({"record_kind": kind}),
        )
        .await
        .expect_err("a kind outside the policy's condition is refused");
        let text = format!("{error:#}");
        assert!(
            text.contains("seat_read_no_matching_entry"),
            "kind `{kind}`: {text}"
        );
    }
}

#[tokio::test]
#[ignore = "requires populated handler binaries via scripts/populate-bundles.sh"]
async fn a_members_own_key_is_refused_records_off_the_seat_path_and_the_operator_reads_all() {
    let (_tmp, _owner, state) = build_test_state_with_live_bundles();
    seed_capability_report(&state);
    let state = Arc::new(state);
    let params = [
        ("records.get", json!({"record_kind": "capability_report"})),
        ("records.list", json!({"record_kind": "capability_report"})),
        ("records.kinds", json!({})),
    ];

    // The member's signed key, holding every records scope, with no seat
    // reader behind the call: one typed refusal for each service.
    for (endpoint, params) in &params {
        let error = direct(
            &state,
            endpoint,
            caller(&test_member_principal()),
            params.clone(),
        )
        .await
        .expect_err("a member key is not the operator");
        match &error {
            HandlerError::Structured { code, status, body } => {
                assert_eq!(code, OPERATOR_KEY_OR_SIGNER_REQUIRED, "{endpoint}: {body}");
                assert_eq!(*status, 403, "{endpoint}: {body}");
            }
            other => panic!("{endpoint}: expected the typed operator refusal, got {other:?}"),
        }
    }

    // The operator reads all three.
    let operator =
        || local_operator_context(&state, SCOPES.iter().map(|s| (*s).to_owned()).collect());
    let got = direct(&state, "records.get", operator(), params[0].1.clone())
        .await
        .unwrap_or_else(|error| panic!("operator get: {error:?}"));
    assert_eq!(got["record"]["verify"]["status"], "verified", "{got}");
    assert_eq!(
        got["record"]["body"]["node_fingerprint"],
        state.identity.fingerprint(),
        "{got}"
    );
    let listed = direct(&state, "records.list", operator(), params[1].1.clone())
        .await
        .unwrap_or_else(|error| panic!("operator list: {error:?}"));
    assert_eq!(listed["schema"], "ryeos.read.records.list/v1", "{listed}");
    assert_eq!(listed["rows"].as_array().map(Vec::len), Some(1), "{listed}");
    let kinds = direct(&state, "records.kinds", operator(), params[2].1.clone())
        .await
        .unwrap_or_else(|error| panic!("operator kinds: {error:?}"));
    assert_eq!(kinds["schema"], "ryeos.read.records.kinds/v1", "{kinds}");
    assert!(
        kinds["rows"].as_array().is_some_and(|rows| rows
            .iter()
            .any(|row| row["record_kind"] == "capability_report")),
        "{kinds}"
    );
}
