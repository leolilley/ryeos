use super::*;
use ryeos_node_runtime::node_policy::sections::self_enrolment::SelfEnrolmentPolicy;

pub(crate) fn key(byte: u8) -> lillux::crypto::Ed25519SigningKey {
    lillux::crypto::Ed25519SigningKey::from_seed(&[byte; 32])
}

pub(crate) fn fingerprint(key: &lillux::crypto::Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn public_key_text(key: &lillux::crypto::Ed25519SigningKey) -> String {
    format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
    )
}

pub(crate) const SCOPE: &str = "ryeos.execute.service.vault/list";
const LIFETIME: u64 = 3_600;
const RENEW_BEFORE: u64 = 600;
/// What a listed role says about an enrolled grant: its lifetime and the
/// lead a renewal waits for.
pub(crate) fn listed_role_terms() -> String {
    format!(
        "limits:\n  {}: {RENEW_BEFORE}\nlifetime_secs: {LIFETIME}\n",
        ryeos_node_runtime::node_policy::sections::self_enrolment::RENEW_BEFORE_LIMIT
    )
}
/// The role the test node names under `unknown_key.listed`.
const LISTED_ROLE: &str = "enrolled";

/// A node-space role holding `capabilities` at scope any, signed by the
/// node key, so a grant naming it reads it live.
pub(crate) fn plant_role(state: &AppState, name: &str, capabilities: &[&str], extra: &str) {
    let entries: String = capabilities
        .iter()
        .map(|capability| format!("\n  - name: {capability}\n    scope: any"))
        .collect();
    let body = format!(
        "capabilities:{entries}\n{extra}expiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: true\nleaver_role: none\n"
    );
    crate::test_support::plant_node_role(
        state,
        name,
        &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    );
}

/// The capability names a grant gives once each role it names is read
/// from the node-space item [`plant_role`] wrote.
pub(crate) fn effective_names(
    state: &AppState,
    grant: &ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant,
) -> Vec<String> {
    let directory = state.config.app_root.join(".ryeos/node/roles");
    ryeos_node_runtime::role_gate::caller_grant_from(
        &grant.content,
        None,
        &ryeos_node_runtime::condition::RequestFacts::default(),
        |name| {
            let text = std::fs::read_to_string(directory.join(format!("{name}.yaml"))).unwrap();
            let body: String = text
                .lines()
                .filter(|line| !line.starts_with('#'))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(
                ryeos_node_runtime::role::Role::parse(name, &serde_yaml::from_str(&body).unwrap())
                    .unwrap(),
            )
        },
    )
    .expect("the grant's roles read")
    .unnarrowed_names()
}

/// A test node whose configured operator holds a wildcard grant, whose
/// owner principal the policy lists, and whose policy is admitted.
// Fields drop in declaration order: the state lets go of the store before
// the store is released, and the directory goes last.
pub(crate) struct Node {
    pub(crate) state: Arc<AppState>,
    pub(crate) operator: ryeos_node_runtime::identity::NodeIdentity,
    pub(crate) owner: String,
    /// Keys added to the operator's pinned principal record, in order.
    added: Vec<lillux::crypto::Ed25519SigningKey>,
    /// Keys the record then retired, in order.
    retired: Vec<lillux::crypto::Ed25519SigningKey>,
    pub(crate) _store: ryeos_app::test_support::TestStateStore,
    pub(crate) _tmp: tempfile::TempDir,
}

fn node_with(scopes: &[&str]) -> Node {
    // The live bundles, so a role the enrolled grant names is read the way a
    // request reads it.
    let (tmp, store, mut state) = crate::test_support::build_test_state_with_bundles();
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let operator_b64 =
        base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes());
    let owner_principal = state
        .engine
        .trust_store
        .owner_for(operator.fingerprint())
        .unwrap()
        .principal;
    // The genesis grant is held by the operator's own identity: a genesis
    // grant naming another holder is refused as moved.
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &operator_b64,
        &ryeos_node_runtime::identity::GrantContent::direct_any(
            owner_principal.clone(),
            "operator",
            &["*".to_owned()],
        ),
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::None,
            authorized_by: AuthorizedBy::principal_request(operator.fingerprint(), None),
            issued: ryeos_node_runtime::identity::Issuance::genesis(
                ryeos_node_runtime::grant_body::test_identity(),
            ),
        },
        state.identity.signing_key(),
        WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
    let owner = owner_principal.to_string();
    let record = SelfEnrolmentRecord::Configured(SelfEnrolmentPolicy {
        schema: 1,
        principals: vec![owner.clone()],
    });
    state.node_policy = Arc::new(
        (*state.node_policy)
            .clone()
            .with_test_record(Arc::new(record.clone())),
    );
    plant_role(&state, LISTED_ROLE, scopes, &listed_role_terms());
    let capabilities: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
    state
        .extensions
        .insert(Arc::new(AdmittedSelfEnrolment::unchecked_for_tests(
            match &record {
                SelfEnrolmentRecord::Configured(policy) => policy.clone(),
                _ => unreachable!("the record was built configured"),
            },
            LISTED_ROLE,
            &capabilities,
        )));
    // The grant is an authority act: the log is started the way the node
    // starts it.
    crate::test_support::start_authority_log(&state);
    Node {
        _tmp: tmp,
        _store: store,
        state: Arc::new(state),
        operator,
        owner,
        added: Vec::new(),
        retired: Vec::new(),
    }
}

pub(crate) fn node() -> Node {
    node_with(&[SCOPE])
}

/// The pinned principal-record entries of the node's app root.
fn pinned_records(node: &Node) -> Vec<ryeos_engine::trust::PrincipalPinEntry> {
    ryeos_engine::trust::load_principal_pins(
        &node.state.config.app_root,
        node.state.identity.verifying_key(),
    )
    .unwrap()
}

/// Add `added` to the operator's principal record (an inception and one
/// `add_key` event per added key), pin the record, and rebuild the state's
/// owner graph from the pins.
fn add_to_record(node: &mut Node, added: &lillux::crypto::Ed25519SigningKey) {
    node.added.push(added.clone());
    pin_record(node);
}

/// [`add_to_record`] for the tests of the enrolled grant's bound.
pub(crate) fn add_to_record_for_bound_tests(
    node: &mut Node,
    added: &lillux::crypto::Ed25519SigningKey,
) {
    add_to_record(node, added);
}

/// Pin the operator's record holding every added key.
fn pin_record(node: &mut Node) {
    use ryeos_engine::trust::PrincipalEventKind;
    let root = node.operator.signing_key().clone();
    let events: Vec<_> = node
        .added
        .iter()
        .map(|key| (PrincipalEventKind::AddKey, &root, key))
        .chain(
            node.retired
                .iter()
                .map(|key| (PrincipalEventKind::RetireKey, &root, key)),
        )
        .collect();
    let record = ryeos_engine::trust::principal_record_for_tests(&root, &events);
    ryeos_engine::trust::write_principal_pin(
        &node.state.config.app_root,
        node.state.identity.signing_key(),
        &record,
        &"a".repeat(64),
    )
    .unwrap();
    let pins = pinned_records(node);
    let state = Arc::get_mut(&mut node.state).expect("the state is not shared yet");
    let engine = Arc::make_mut(&mut state.engine);
    engine.trust_store = engine.trust_store.clone().with_principal_records(pins);
}

pub(crate) fn caller(key: &lillux::crypto::Ed25519SigningKey) -> HandlerContext {
    crate::test_support::gated::fresh_request(
        HandlerContext::new(format!("fp:{}", fingerprint(key)), Vec::new(), true)
            .with_signed_request_digest(Some("b".repeat(64))),
    )
}

pub(crate) fn request(key: &lillux::crypto::Ed25519SigningKey) -> Request {
    Request {
        public_key: public_key_text(key),
    }
}

pub(crate) fn code_of(error: HandlerError) -> String {
    match error {
        HandlerError::Structured { code, .. } => code,
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

pub(crate) fn grant_of(
    node: &Node,
    key: &lillux::crypto::Ed25519SigningKey,
) -> Option<ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant> {
    ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &fingerprint(key),
        &node.state.config.authorized_keys_dir,
        &node.state.identity,
    )
    .ok()
    .flatten()
}

#[tokio::test]
async fn self_enrol_writes_the_listed_role_and_expiry_for_a_key_added_to_the_owners_record() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(81);
    add_to_record(&mut node, &laptop);
    let before = lillux::time::unix_secs_now();

    let response = handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .expect("a key joined to the operator's owner enrols");
    assert_eq!(response["scopes"], serde_json::json!([SCOPE]));
    assert_eq!(response["path"], "listed");
    assert_eq!(response["role"], LISTED_ROLE);
    assert_eq!(response["owner"], node.owner.as_str());

    let grant = grant_of(&node, &laptop).expect("the grant was written");
    // The grant names the listed role and gives nothing directly.
    assert_eq!(grant.content.roles, vec![LISTED_ROLE.to_owned()]);
    assert!(grant.gate_scopes().is_empty());
    assert_eq!(effective_names(&node.state, &grant), vec![SCOPE.to_owned()]);
    let GrantExpiry::At(expires) = grant.expires_at else {
        panic!("an enrolled grant expires");
    };
    assert!(expires >= before + LIFETIME && expires <= before + LIFETIME + 60);
    let evidence = EnrolmentEvidence::parse(grant.evidence()).expect("evidence is recorded");
    assert_eq!(evidence.owner, node.owner);
    assert!(evidence.via.contains("\"record\""), "{}", evidence.via);
    assert_eq!(
        evidence.policy_generation,
        node.state.node_policy.generation_digest()
    );
    assert_eq!(
        grant.authorized_by.request_digest.as_deref(),
        Some("b".repeat(64).as_str())
    );

    // Enrolling again is refused with the one code, not a conflict.
    let again = handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(again), NOT_ELIGIBLE);
}

/// A key the operator's own principal record holds, once enrolled, is a
/// member of that owner and not the operator: the narrow operator judge
/// refuses it, and request authentication gives it exactly the listed
/// role's capabilities, with no operator standing. The configured operator
/// key still passes the same judge.
#[tokio::test]
async fn self_enrol_an_operator_owned_key_is_not_judged_as_the_operator() {
    ryeos_engine::skip_without_live_bundles!();
    use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

    let mut node = node();
    let laptop = key(86);
    add_to_record(&mut node, &laptop);
    handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .expect("a key joined to the operator's owner enrols");
    let laptop_key = format!("fp:{}", fingerprint(&laptop));
    let operator_key = format!("fp:{}", node.operator.fingerprint());
    let context = |key: &str, class| {
        HandlerContext::new_with_authority(
            key.to_owned(),
            vec!["*".to_owned()],
            true,
            Some(class),
            None,
        )
    };

    // The narrow judge: not the operator, by key or by request.
    assert!(!ryeos_app::operator_authority::is_operator_key(
        &node.state.config.app_root,
        &node.state.engine.trust_store,
        &laptop_key,
    ));
    let refused = ryeos_app::operator_authority::require_admitted_operator(
        &node.state,
        &context(&laptop_key, AuthorizedKeyPrincipalClass::LocalClient),
    )
    .expect_err("an operator-owned enrolled key is not the operator");
    assert!(
        format!("{refused:#}").contains("operator_key_required"),
        "{refused:#}"
    );
    assert!(
        ryeos_app::operator_authority::require_admitted_operator_or_this_node(
            &node.state,
            &context(&laptop_key, AuthorizedKeyPrincipalClass::LocalClient),
        )
        .is_err()
    );

    // Request authentication gives it exactly the listed role: its
    // capability, not the operator's wildcard.
    let grant = grant_of(&node, &laptop).expect("the grant was written");
    assert_eq!(effective_names(&node.state, &grant), vec![SCOPE.to_owned()]);

    // The configured operator key still passes the same judge.
    assert!(ryeos_app::operator_authority::is_operator_key(
        &node.state.config.app_root,
        &node.state.engine.trust_store,
        &operator_key,
    ));
    ryeos_app::operator_authority::require_admitted_operator(
        &node.state,
        &context(&operator_key, AuthorizedKeyPrincipalClass::LocalClient),
    )
    .expect("the configured operator is the operator");
}

#[tokio::test]
async fn self_enrol_refuses_every_ineligible_key_with_the_one_code() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    // A key of another principal: it resolves to its own solo principal.
    let stranger = key(82);
    let error = handle(request(&stranger), caller(&stranger), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(error), NOT_ELIGIBLE);

    // The node key and the configured operator never enrol.
    let node_key = node.state.identity.signing_key().clone();
    for refused in [&node_key, node.operator.signing_key()] {
        let error = handle(request(refused), caller(refused), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
    }

    // A key of the record signing a request that names another key.
    let member_key = key(83);
    add_to_record(&mut node, &member_key);
    let error = handle(request(&stranger), caller(&member_key), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(error), NOT_ELIGIBLE);
    assert!(grant_of(&node, &stranger).is_none());
}

#[tokio::test]
async fn self_enrol_refuses_an_authoring_key_and_a_retired_key() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let authoring = key(84);
    let retired = key(85);
    add_to_record(&mut node, &authoring);
    add_to_record(&mut node, &retired);
    let pins = pinned_records(&node);
    {
        let state = Arc::get_mut(&mut node.state).unwrap();
        let engine = Arc::make_mut(&mut state.engine);
        let records = vec![
            ryeos_engine::trust::SignerRecord::new(
                &authoring.public_key(),
                "authoring",
                ryeos_engine::trust::SignerRole::Authoring,
                ryeos_engine::trust::SignerScope::authoring_default(),
                ryeos_engine::trust::SignerStatus::Active,
            ),
            ryeos_engine::trust::SignerRecord::new(
                &retired.public_key(),
                "retired",
                ryeos_engine::trust::SignerRole::Operator,
                ryeos_engine::trust::SignerScope::operator_default(),
                ryeos_engine::trust::SignerStatus::Retired,
            ),
        ];
        engine.trust_store = ryeos_engine::trust::TrustStore::from_registry(
            state.identity.verifying_key().clone(),
            records,
        )
        .unwrap()
        .with_succession_chain(&[])
        .with_principal_records(pins);
    }
    for refused in [&authoring, &retired] {
        let error = handle(request(refused), caller(refused), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
        assert!(grant_of(&node, refused).is_none());
    }
}

#[tokio::test]
async fn self_enrol_refuses_when_the_operators_grant_is_gone() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(86);
    add_to_record(&mut node, &laptop);
    std::fs::remove_file(
        node.state
            .config
            .authorized_keys_dir
            .join(format!("{}.toml", node.operator.fingerprint())),
    )
    .unwrap();
    let error = handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(error), NOT_ELIGIBLE);
}

#[tokio::test]
async fn self_enrol_is_off_when_the_policy_was_never_admitted() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(87);
    add_to_record(&mut node, &laptop);
    let state = Arc::get_mut(&mut node.state).unwrap();
    state.extensions = Arc::new(ryeos_app::extension_state::ExtensionState::new());
    let error = handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(error), NOT_ELIGIBLE);
}

#[tokio::test]
async fn self_enrol_renew_rechecks_eligibility_and_waits_for_the_window() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(88);
    add_to_record(&mut node, &laptop);
    handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .unwrap();

    // A fresh grant is not yet near its end.
    let early = handle_renew(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(early), NOT_ELIGIBLE);

    // Bring the grant inside the renewal window by re-dating it.
    let existing = grant_of(&node, &laptop).unwrap();
    let near_end = GrantTerms {
        expires_at: GrantExpiry::At(lillux::time::unix_secs_now() + RENEW_BEFORE / 2),
        authorized_by: existing.authorized_by.clone(),
        issued: existing.issued.clone(),
    };
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &node.state.config.authorized_keys_dir,
        &fingerprint(&laptop),
        &public_key_text(&laptop)["ed25519:".len()..],
        &existing.content,
        &existing.created_at,
        &near_end,
        &node.state.identity,
        WildcardPolicy::Reject,
        false,
        None,
        false,
    )
    .unwrap();

    let before = lillux::time::unix_secs_now();
    let renewed = handle_renew(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .expect("a grant inside the window renews");
    assert_eq!(renewed["scopes"], serde_json::json!([SCOPE]));
    let GrantExpiry::At(expires) = grant_of(&node, &laptop).unwrap().expires_at else {
        panic!("a renewed grant expires");
    };
    assert!(expires >= before + LIFETIME && expires <= before + LIFETIME + 60);

    // The renewal judges eligibility again: once the key's record is gone
    // from the owner graph the same request is refused.
    {
        let state = Arc::get_mut(&mut node.state).unwrap();
        let engine = Arc::make_mut(&mut state.engine);
        engine.trust_store = engine
            .trust_store
            .clone()
            .with_principal_records(Vec::new());
    }
    let existing = grant_of(&node, &laptop).unwrap();
    let near_end = GrantTerms {
        expires_at: GrantExpiry::At(lillux::time::unix_secs_now() + RENEW_BEFORE / 2),
        authorized_by: existing.authorized_by.clone(),
        issued: existing.issued.clone(),
    };
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &node.state.config.authorized_keys_dir,
        &fingerprint(&laptop),
        &public_key_text(&laptop)["ed25519:".len()..],
        &existing.content,
        &existing.created_at,
        &near_end,
        &node.state.identity,
        WildcardPolicy::Reject,
        false,
        None,
        false,
    )
    .unwrap();
    let refused = handle_renew(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(refused), NOT_ELIGIBLE);
}

#[tokio::test]
async fn self_enrol_an_enrolled_key_cannot_enrol_another_key() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(89);
    let phone = key(90);
    add_to_record(&mut node, &laptop);
    add_to_record(&mut node, &phone);
    handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .unwrap();
    // The enrolled laptop signs a request naming the phone's key.
    let error = handle(request(&phone), caller(&laptop), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(error), NOT_ELIGIBLE);
    assert!(grant_of(&node, &phone).is_none());
    // And its grant holds none of the scopes that would let it authorize.
    let grant = grant_of(&node, &laptop).unwrap();
    assert!(
        !grant
            .content
            .capability_names()
            .iter()
            .any(|scope| scope.contains("identity/authorize-key"))
    );
}

#[test]
fn self_enrol_attempts_are_bounded_per_key_and_the_table_is_bounded() {
    let mut guard = AttemptGuard::default();
    let now = Instant::now();
    for _ in 0..ATTEMPTS_PER_WINDOW {
        assert!(guard.admit("fp:a", now));
    }
    assert!(
        !guard.admit("fp:a", now),
        "a key over its bound is refused, whatever its outcomes were"
    );
    assert!(guard.admit("fp:b", now), "another key is counted apart");
    assert!(
        guard.admit("fp:a", now + ATTEMPT_WINDOW + Duration::from_secs(1)),
        "the count lapses with the window"
    );
    let mut full = AttemptGuard::default();
    for index in 0..MAX_TRACKED_KEYS {
        assert!(full.admit(&format!("fp:{index}"), now));
    }
    assert!(!full.admit("fp:one-more", now));
}

#[tokio::test]
async fn self_enrol_over_the_attempt_bound_is_refused_with_its_own_code() {
    ryeos_engine::skip_without_live_bundles!();
    let node = node();
    let spammer = key(91);
    let mut last = None;
    for _ in 0..=ATTEMPTS_PER_WINDOW {
        last = Some(
            handle(request(&spammer), caller(&spammer), node.state.clone())
                .await
                .unwrap_err(),
        );
    }
    assert_eq!(code_of(last.unwrap()), ATTEMPTS_EXCEEDED);
}

/// The node's own admission of the listed role turns away every
/// capability the caps refuse, each with its typed code, naming the field
/// and the role.
#[test]
fn self_enrol_the_node_admits_no_listed_capability_the_caps_refuse() {
    ryeos_engine::skip_without_live_bundles!();
    use ryeos_node_runtime::node_policy::sections::self_enrolment::{
        RoleRefusal, SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE, SELF_ENROLMENT_SCOPE_UNKNOWN,
    };
    let node = node();
    let operator_scopes = vec!["*".to_owned()];
    let record = SelfEnrolmentRecord::Configured(SelfEnrolmentPolicy {
        schema: 1,
        principals: vec![node.owner.clone()],
    });
    fn listed(capabilities: &[String]) -> PathRole<'_> {
        PathRole {
            field: "unknown_key.listed",
            role: LISTED_ROLE,
            capabilities,
        }
    }
    for (scope, code) in [
        // A service no bundle installs, and a capability of a family that
        // names no item at all.
        (
            "ryeos.execute.service.not-installed/list",
            SELF_ENROLMENT_SCOPE_UNKNOWN,
        ),
        ("ryeos.execute.tool.example", SELF_ENROLMENT_SCOPE_UNKNOWN),
    ] {
        let capabilities = vec![scope.to_owned()];
        let error = admit_policy(
            &node.state,
            &record,
            Some(&listed(&capabilities)),
            &operator_scopes,
        )
        .unwrap_err();
        let refusal = error
            .downcast_ref::<RoleRefusal>()
            .expect("a typed refusal");
        assert_eq!(refusal.code(), code, "{scope}");
        let text = format!("{error:#}");
        assert!(text.contains("`unknown_key.listed`"), "{text}");
        assert!(text.contains(LISTED_ROLE), "{text}");
    }
    // A service the node does install is refused as a service capability.
    let capabilities = vec!["ryeos.execute.service.vault/list".to_owned()];
    let facts = AdmissionFacts {
        operator_scopes: &operator_scopes,
    };
    let refusal = record
        .admit(Some(&listed(&capabilities)), &facts, &|_| {
            ScopeSubject::Service
        })
        .unwrap_err();
    assert_eq!(refusal.code(), SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE);
    // With no listed role named, the listed path is closed.
    assert!(!admit_policy(&node.state, &record, None, &operator_scopes).unwrap());
}
