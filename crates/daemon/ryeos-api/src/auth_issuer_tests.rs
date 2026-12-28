//! A grant passed on is judged live against its issuer's holdings, read from
//! the grant files on the node at each request; an admission stands on its
//! own.

use super::*;
use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::grant_body::{GrantCapability, GrantScope};
use ryeos_node_runtime::identity::{GrantContent, GrantTerms, Issuance};
use ryeos_runtime::grant_check::{IssuerBreak, Judged};
use ryeos_state::principal_id::PrincipalId;

const READ: &str = "ryeos.execute.service.vault/list";
const OTHER: &str = "ryeos.execute.service.health/status";

/// A node whose trust store knows `keys`, each acting for its own identity.
fn node(
    keys: &[&Ed25519SigningKey],
) -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    AppState,
) {
    let (tmp, store_owner, mut state) = crate::test_support::build_test_state_with_bundles();
    let records: Vec<_> = state
        .engine
        .trust_store
        .records()
        .cloned()
        .chain(keys.iter().map(|key| {
            let mut record = ryeos_engine::trust::SignerRecord::new(
                &key.public_key(),
                "issuer-test-signer",
                ryeos_engine::trust::SignerRole::Operator,
                ryeos_engine::trust::SignerScope {
                    spaces: vec![ryeos_engine::trust::SignerSpace::Bundle],
                    kinds: vec!["*".to_owned()],
                    projects: Vec::new(),
                },
                ryeos_engine::trust::SignerStatus::Active,
            );
            record.event = "e".repeat(64);
            record
        }))
        .collect();
    std::sync::Arc::make_mut(&mut state.engine).trust_store =
        ryeos_engine::trust::TrustStore::from_registry(
            state.identity.verifying_key().clone(),
            records,
        )
        .unwrap()
        .with_succession_chain(&[]);
    (tmp, store_owner, state)
}

fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn identity(state: &AppState, key: &Ed25519SigningKey) -> PrincipalId {
    state
        .engine
        .trust_store
        .owner_for(&fingerprint(key))
        .unwrap()
        .principal
}

/// Write `key`'s grant, giving `capabilities`, issued as `issued`; any grant
/// the key held before is replaced.
fn grant(
    state: &AppState,
    key: &Ed25519SigningKey,
    issued: Issuance,
    capabilities: &[(&str, GrantScope)],
) {
    grant_requiring(state, key, issued, capabilities, Vec::new());
}

/// [`grant`] whose grant requires `conditions`.
fn grant_requiring(
    state: &AppState,
    key: &Ed25519SigningKey,
    issued: Issuance,
    capabilities: &[(&str, GrantScope)],
    conditions: Vec<ryeos_node_runtime::condition::Condition>,
) {
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint(key),
        &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
        &GrantContent {
            identity: identity(state, key),
            label: "issuer-test".to_owned(),
            // A grant that stands on its own may issue; a passed-on grant names
            // no role.
            roles: if issued.kind == ryeos_node_runtime::grant_body::IssueKind::PassedOn {
                Vec::new()
            } else {
                crate::test_support::plant_issuer_fixture_role(state);
                vec![crate::test_support::ISSUER_FIXTURE_ROLE.to_owned()]
            },
            capabilities: capabilities
                .iter()
                .map(|(name, scope)| GrantCapability {
                    name: (*name).to_owned(),
                    scope: scope.clone(),
                    resources: None,
                    pass_on: true,
                    conditions: Vec::new(),
                })
                .collect(),
            conditions,
        },
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            issued,
            ..GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
}

fn admitted(state: &AppState, key: &Ed25519SigningKey) -> Issuance {
    Issuance::admission(identity(state, key), "token")
}

fn passed_on_by(state: &AppState, issuer: &Ed25519SigningKey) -> Issuance {
    Issuance::passed_on(identity(state, issuer), &fingerprint(issuer))
}

/// How `key`'s presented grant judges its `READ` entry now.
fn read_entry(state: &AppState, key: &Ed25519SigningKey, nonce: &str) -> Judged {
    entry(state, key, nonce, READ)
}

/// How `key`'s presented grant judges its `capability` entry now.
fn entry(state: &AppState, key: &Ed25519SigningKey, nonce: &str, capability: &str) -> Judged {
    let principal = admit(state, key, nonce)
        .unwrap_or_else(|error| panic!("{nonce}: the request is not admitted: {error}"));
    principal
        .caller_grant
        .expect("a key acting in its own right carries its grant")
        .entries
        .into_iter()
        .find(|entry| entry.capability == capability)
        .unwrap_or_else(|| panic!("{nonce}: the grant has no {capability} entry"))
        .conditions
}

/// One signed request from `key` over the network, as admission answers it.
fn admit(
    state: &AppState,
    key: &Ed25519SigningKey,
    nonce: &str,
) -> Result<Principal, RequestAuthError> {
    let uri: axum::http::Uri = "/execute".parse().unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let content_hash = request_content_hash(
        "POST",
        &canonical_path(&uri),
        &lillux::cas::sha256_hex(b"{}"),
        &timestamp,
        nonce,
        &state.identity.principal_id(),
    );
    let signature = key.sign(content_hash.as_bytes());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "x-ryeos-key-id",
        format!("fp:{}", fingerprint(key)).parse().unwrap(),
    );
    headers.insert("x-ryeos-timestamp", timestamp.parse().unwrap());
    headers.insert("x-ryeos-nonce", nonce.parse().unwrap());
    headers.insert(
        "x-ryeos-signature",
        base64::engine::general_purpose::STANDARD
            .encode(signature.as_bytes())
            .parse()
            .unwrap(),
    );
    verify_request_arriving(state, Arrival::Network, "POST", &uri, &headers, b"{}")
}

fn not_holding(judged: &Judged, link: &PrincipalId) -> bool {
    matches!(
        judged,
        Judged::IssuerBroken {
            cause: IssuerBreak::NotHolding,
            link: Some(named),
            ..
        } if *named == link.to_string()
    )
}

#[test]
fn a_passed_on_grant_stops_when_its_issuer_loses_the_capability_and_an_admission_stands() {
    ryeos_engine::skip_without_live_bundles!();
    let (a, b, c) = (
        Ed25519SigningKey::from_seed(&[141u8; 32]),
        Ed25519SigningKey::from_seed(&[142u8; 32]),
        Ed25519SigningKey::from_seed(&[143u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&a, &b, &c]);
    let a_id = identity(&state, &a);
    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[(READ, GrantScope::Any), (OTHER, GrantScope::Any)],
    );
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[(READ, GrantScope::Any)],
    );
    // C was admitted by A: an admission stands whatever A holds later.
    grant(
        &state,
        &c,
        Issuance::admission(a_id.clone(), "token"),
        &[(READ, GrantScope::Any)],
    );
    assert_eq!(read_entry(&state, &b, "b-before"), Judged::Met);
    assert_eq!(read_entry(&state, &c, "c-before"), Judged::Met);

    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[(OTHER, GrantScope::Any)],
    );
    assert!(not_holding(&read_entry(&state, &b, "b-lost"), &a_id));
    assert_eq!(read_entry(&state, &c, "c-lost"), Judged::Met);

    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[(READ, GrantScope::Any), (OTHER, GrantScope::Any)],
    );
    assert_eq!(read_entry(&state, &b, "b-restored"), Judged::Met);
}

#[test]
fn a_three_link_chain_breaks_for_every_link_below_the_first_that_lost_it() {
    ryeos_engine::skip_without_live_bundles!();
    let (a, b, c) = (
        Ed25519SigningKey::from_seed(&[144u8; 32]),
        Ed25519SigningKey::from_seed(&[145u8; 32]),
        Ed25519SigningKey::from_seed(&[146u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&a, &b, &c]);
    let a_id = identity(&state, &a);
    grant(&state, &a, admitted(&state, &a), &[(READ, GrantScope::Any)]);
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[(READ, GrantScope::Any)],
    );
    grant(
        &state,
        &c,
        passed_on_by(&state, &b),
        &[(READ, GrantScope::Any)],
    );
    assert_eq!(read_entry(&state, &c, "c-whole"), Judged::Met);

    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[(OTHER, GrantScope::Any)],
    );
    assert!(not_holding(&read_entry(&state, &b, "b-broken"), &a_id));
    // C's refusal names the link that broke, A, not its own issuer B.
    assert!(not_holding(&read_entry(&state, &c, "c-broken"), &a_id));

    grant(&state, &a, admitted(&state, &a), &[(READ, GrantScope::Any)]);
    assert_eq!(read_entry(&state, &b, "b-mended"), Judged::Met);
    assert_eq!(read_entry(&state, &c, "c-mended"), Judged::Met);

    // Narrow A below B's grant: A holds READ only for its own things.
    grant(&state, &a, admitted(&state, &a), &[(READ, GrantScope::Own)]);
    assert!(not_holding(&read_entry(&state, &b, "b-narrowed"), &a_id));
}

#[test]
fn a_wildcard_passed_on_does_not_reach_a_name_the_issuer_holds_more_narrowly() {
    ryeos_engine::skip_without_live_bundles!();
    let (a, b) = (
        Ed25519SigningKey::from_seed(&[147u8; 32]),
        Ed25519SigningKey::from_seed(&[148u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&a, &b]);
    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[("*", GrantScope::Any), (READ, GrantScope::Own)],
    );
    // Written directly: the issue step refuses it, so this plants what a
    // grant file could hold.
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[
            ("ryeos.execute.*", GrantScope::Any),
            (READ, GrantScope::Any),
            (OTHER, GrantScope::Any),
        ],
    );
    let a_id = identity(&state, &a);
    // B would reach READ on another's object through the wildcard with none
    // of A's restriction, so the wildcard is not held; nor is READ at any.
    let wildcard = entry(&state, &b, "b-wildcard", "ryeos.execute.*");
    assert!(not_holding(&wildcard, &a_id), "{wildcard:?}");
    assert!(not_holding(&read_entry(&state, &b, "b-exact"), &a_id));
    // A name A's narrower entry does not touch is held through `*`.
    assert_eq!(entry(&state, &b, "b-other", OTHER), Judged::Met);
}

#[test]
fn an_issuer_with_no_live_grant_is_named_missing() {
    ryeos_engine::skip_without_live_bundles!();
    let (a, b) = (
        Ed25519SigningKey::from_seed(&[149u8; 32]),
        Ed25519SigningKey::from_seed(&[150u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&a, &b]);
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[(READ, GrantScope::Any)],
    );
    let judged = read_entry(&state, &b, "b-orphan");
    assert!(
        matches!(
            &judged,
            Judged::IssuerBroken {
                cause: IssuerBreak::Missing,
                link: Some(named),
                ..
            } if *named == identity(&state, &a).to_string()
        ),
        "{judged:?}"
    );
}

#[test]
fn a_key_that_acts_for_no_one_holds_nothing_and_a_node_that_cannot_tell_fails_to_read() {
    use ryeos_engine::trust::{OwnerRefusal, SignerStatus};
    for refusal in [
        OwnerRefusal::KeyNotActive {
            status: SignerStatus::Retired,
        },
        OwnerRefusal::KeyNotActive {
            status: SignerStatus::Revoked,
        },
        OwnerRefusal::NotAFingerprint("x".to_owned()),
        OwnerRefusal::RecordConflict {
            key: "k".to_owned(),
        },
    ] {
        assert_eq!(
            issuer_key_identity(Err(refusal.clone())),
            Ok(None),
            "{refusal:?}"
        );
    }
    for refusal in [
        OwnerRefusal::Unavailable,
        OwnerRefusal::ChainCorrupt {
            keys: vec!["k".to_owned()],
        },
    ] {
        let cause = issuer_key_identity(Err(refusal.clone())).unwrap_err();
        assert!(cause.starts_with(refusal.code()), "{cause}");
    }
}

#[test]
fn a_node_that_cannot_resolve_the_issuers_key_answers_unavailable_not_a_refusal_of_the_caller() {
    ryeos_engine::skip_without_live_bundles!();
    let (a, b) = (
        Ed25519SigningKey::from_seed(&[153u8; 32]),
        Ed25519SigningKey::from_seed(&[154u8; 32]),
    );
    let (_tmp, _store_owner, mut state) = node(&[&a, &b]);
    grant(&state, &a, admitted(&state, &a), &[(READ, GrantScope::Any)]);
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[(READ, GrantScope::Any)],
    );
    // The same signers with no succession records: the node cannot resolve
    // which identity any key acts for.
    let records: Vec<_> = state.engine.trust_store.records().cloned().collect();
    std::sync::Arc::make_mut(&mut state.engine).trust_store =
        ryeos_engine::trust::TrustStore::from_registry(
            state.identity.verifying_key().clone(),
            records,
        )
        .unwrap();
    let uri: axum::http::Uri = "/execute".parse().unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let content_hash = request_content_hash(
        "POST",
        &canonical_path(&uri),
        &lillux::cas::sha256_hex(b"{}"),
        &timestamp,
        "b-unresolved",
        &state.identity.principal_id(),
    );
    let signature = b.sign(content_hash.as_bytes());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "x-ryeos-key-id",
        format!("fp:{}", fingerprint(&b)).parse().unwrap(),
    );
    headers.insert("x-ryeos-timestamp", timestamp.parse().unwrap());
    headers.insert("x-ryeos-nonce", "b-unresolved".parse().unwrap());
    headers.insert(
        "x-ryeos-signature",
        base64::engine::general_purpose::STANDARD
            .encode(signature.as_bytes())
            .parse()
            .unwrap(),
    );
    match verify_request_arriving(&state, Arrival::Network, "POST", &uri, &headers, b"{}") {
        Err(RequestAuthError::Machine(cause)) => {
            assert!(cause.contains("owner_resolution_unavailable"), "{cause}")
        }
        Err(other) => panic!("refused for another cause: {other}"),
        Ok(_) => panic!("admitted although the issuer's key cannot be resolved"),
    }
}

/// The custody condition the tests' issuer holds `READ` under.
fn custody_condition() -> ryeos_node_runtime::condition::Condition {
    use ryeos_node_runtime::condition::KeyCustody;
    ryeos_node_runtime::condition::Condition::Custody {
        accepted: vec![KeyCustody::File, KeyCustody::HardwareStore],
    }
}

/// `issuer` asks the node, through `authorize-key`, to pass `READ` on to
/// `receiver`, stating the receiver's custody as `custody`.
fn pass_read_on(
    state: &std::sync::Arc<AppState>,
    issuer: &Ed25519SigningKey,
    receiver: &Ed25519SigningKey,
    custody: Option<ryeos_node_runtime::condition::KeyCustody>,
) -> crate::handler_error::HandlerResult<serde_json::Value> {
    pass_read_on_for(state, issuer, receiver, custody, None)
}

/// [`pass_read_on`], narrowed to `resources` when given.
fn pass_read_on_for(
    state: &std::sync::Arc<AppState>,
    issuer: &Ed25519SigningKey,
    receiver: &Ed25519SigningKey,
    custody: Option<ryeos_node_runtime::condition::KeyCustody>,
    resources: Option<Vec<String>>,
) -> crate::handler_error::HandlerResult<serde_json::Value> {
    let context = crate::test_support::gated(
        state,
        // The gate names a key caller by its canonical `fp:` id.
        crate::handler_context::HandlerContext::new(
            format!("fp:{}", fingerprint(issuer)),
            vec![READ.to_owned()],
            true,
        )
        .with_signed_request_digest(Some("d".repeat(64))),
        "ryeos.execute.service.identity/authorize-key",
    );
    let request = crate::handlers::authorize_key::Request {
        public_key: format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(receiver.public_key().raw_bytes())
        ),
        label: "receiver".to_owned(),
        scopes: vec![READ.to_owned()],
        lifetime_secs: None,
        custody,
        resources,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(crate::handlers::authorize_key::handle(
        request,
        context,
        state.clone(),
    ))
}

#[test]
fn a_holder_under_a_custody_condition_passes_it_on_with_the_receivers_custody_and_the_receiver_acts()
 {
    ryeos_engine::skip_without_live_bundles!();
    use ryeos_node_runtime::condition::KeyCustody;
    let (issuer, receiver) = (
        Ed25519SigningKey::from_seed(&[155u8; 32]),
        Ed25519SigningKey::from_seed(&[156u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&issuer, &receiver]);
    grant_requiring(
        &state,
        &issuer,
        admitted(&state, &issuer),
        &[("*", GrantScope::Any)],
        vec![custody_condition()],
    );
    let state = std::sync::Arc::new(state);
    pass_read_on(&state, &issuer, &receiver, Some(KeyCustody::HardwareStore)).unwrap();

    let written = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint(&receiver),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    assert_eq!(written.content.conditions, vec![custody_condition()]);
    assert_eq!(written.issued.custody, Some(KeyCustody::HardwareStore));
    assert!(written.issued.was_passed_on_by(&fingerprint(&issuer)));
    // The receiver meets the carried condition with the custody stated for
    // it, and its issuer covers what it was passed.
    assert_eq!(read_entry(&state, &receiver, "receiver-acts"), Judged::Met);
}

#[test]
fn passing_on_under_a_custody_condition_without_the_receivers_custody_is_refused_at_write() {
    ryeos_engine::skip_without_live_bundles!();
    let (issuer, receiver) = (
        Ed25519SigningKey::from_seed(&[157u8; 32]),
        Ed25519SigningKey::from_seed(&[158u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&issuer, &receiver]);
    grant_requiring(
        &state,
        &issuer,
        admitted(&state, &issuer),
        &[("*", GrantScope::Any)],
        vec![custody_condition()],
    );
    let state = std::sync::Arc::new(state);
    match pass_read_on(&state, &issuer, &receiver, None).unwrap_err() {
        crate::handler_error::HandlerError::Structured { code, status, .. } => {
            assert_eq!(code, "grant_custody_missing");
            assert_eq!(status, 400);
        }
        other => panic!("expected a typed refusal, got {other:?}"),
    }
    assert!(
        ryeos_node_runtime::identity::load_verified_authorized_key(
            &fingerprint(&receiver),
            &state.config.authorized_keys_dir,
            &state.identity,
        )
        .unwrap()
        .is_none(),
        "a refused pass-on writes no grant"
    );
}

#[test]
fn a_receiver_whose_stated_custody_the_condition_does_not_accept_is_refused_when_it_acts() {
    ryeos_engine::skip_without_live_bundles!();
    use ryeos_node_runtime::condition::KeyCustody;
    let (issuer, browser, volume) = (
        Ed25519SigningKey::from_seed(&[159u8; 32]),
        Ed25519SigningKey::from_seed(&[160u8; 32]),
        Ed25519SigningKey::from_seed(&[161u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&issuer, &browser, &volume]);
    grant_requiring(
        &state,
        &issuer,
        admitted(&state, &issuer),
        &[("*", GrantScope::Any)],
        vec![custody_condition()],
    );
    let state = std::sync::Arc::new(state);
    // Written as stated: a browser store is not among the accepted, and a key
    // file on this node's volume is never met by a statement.
    for (receiver, custody) in [
        (&browser, KeyCustody::BrowserNonExtractable),
        (&volume, KeyCustody::NodeVolumeFile),
    ] {
        pass_read_on(&state, &issuer, receiver, Some(custody)).unwrap();
        match admit(&state, receiver, &format!("receiver-{custody:?}")) {
            Err(RequestAuthError::Condition(unmet)) => {
                assert_eq!(unmet.code(), "condition_unmet");
                assert!(unmet.found.contains("stated at authorization"), "{unmet}");
            }
            Err(other) => panic!("refused for another cause: {other}"),
            Ok(_) => panic!("admitted although its stated custody is not accepted"),
        }
    }
}

#[test]
fn the_issuers_own_custody_is_still_judged_on_its_own_request() {
    ryeos_engine::skip_without_live_bundles!();
    let issuer = Ed25519SigningKey::from_seed(&[162u8; 32]);
    let (_tmp, _store_owner, state) = node(&[&issuer]);
    grant_requiring(
        &state,
        &issuer,
        admitted(&state, &issuer),
        &[("*", GrantScope::Any)],
        vec![custody_condition()],
    );
    match admit(&state, &issuer, "issuer-unstated") {
        Err(RequestAuthError::Condition(unmet)) => {
            assert!(unmet.found.contains("none stated"), "{unmet}")
        }
        Err(other) => panic!("refused for another cause: {other}"),
        Ok(_) => panic!("the issuer acted with no custody stated for its own key"),
    }
}

/// Write `key`'s grant for `OTHER`, never expiring, issued as `issued`.
fn never_expiring(state: &AppState, key: &Ed25519SigningKey, issued: Issuance) {
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint(key),
        &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
        &GrantContent {
            identity: identity(state, key),
            label: "issuer-test".to_owned(),
            roles: Vec::new(),
            capabilities: vec![GrantCapability::any(OTHER)],
            conditions: Vec::new(),
        },
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::None,
            issued,
            ..GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
}

#[test]
fn a_first_holder_admitted_at_genesis_acts_on_a_grant_that_never_expires() {
    ryeos_engine::skip_without_live_bundles!();
    let holder = Ed25519SigningKey::from_seed(&[171u8; 32]);
    let (_tmp, _store, state) = node(&[&holder]);
    let node_identity = ryeos_node_runtime::identity::identity_of_key(
        &state.engine.trust_store,
        state.identity.fingerprint(),
    )
    .unwrap();
    never_expiring(&state, &holder, Issuance::genesis(node_identity));
    admit(&state, &holder, "genesis-holder").expect("a genesis holder is admitted");

    // Any other grant without an end is still refused: only the configured
    // operator's or a genesis holder's may have none.
    never_expiring(&state, &holder, admitted(&state, &holder));
    match admit(&state, &holder, "admitted-holder") {
        Err(RequestAuthError::Grant(AuthorizedKeyError::NeverExpiresNotOperator { .. })) => {}
        other => panic!("expected grant_never_expires_not_operator, got {other:?}"),
    }
    never_expiring(
        &state,
        &holder,
        Issuance::genesis(ryeos_node_runtime::grant_body::test_identity()),
    );
    match admit(&state, &holder, "foreign-genesis") {
        Err(RequestAuthError::Grant(AuthorizedKeyError::NeverExpiresNotOperator { .. })) => {}
        other => panic!("expected grant_never_expires_not_operator, got {other:?}"),
    }
}

/// Whether the service gate admits `READ` for `key` at an object `owner` owns
/// (`resource` when it names one), judging the grant its request presents.
fn gate_admits(
    state: &AppState,
    key: &Ed25519SigningKey,
    nonce: &str,
    owner: &PrincipalId,
    resource: Option<&str>,
) -> bool {
    let principal = admit(state, key, nonce)
        .unwrap_or_else(|error| panic!("{nonce}: the request is not admitted: {error}"));
    let at_gate = ryeos_runtime::grant_check::CallerGrant::at_gate(
        principal.caller_grant.as_ref(),
        &principal.scopes,
    );
    let terms = ryeos_app::service_gate::GateTerms {
        required_caps: vec![READ.to_owned()],
        exact: false,
        named: Vec::new(),
        requires_fresh_act: false,
    };
    let target = ryeos_runtime::grant_check::Target {
        owner: ryeos_runtime::grant_check::Owner::Known(owner.clone()),
        resource: resource.map(str::to_owned),
    };
    ryeos_app::service_gate::decide(
        &ryeos_runtime::authorizer::Authorizer::new(),
        &at_gate,
        false,
        &terms,
        &target,
    )
    .is_ok()
}

#[test]
fn a_capability_given_by_name_reaches_what_the_giver_owns_and_nothing_another_identity_owns() {
    ryeos_engine::skip_without_live_bundles!();
    let (issuer, receiver, stranger) = (
        Ed25519SigningKey::from_seed(&[163u8; 32]),
        Ed25519SigningKey::from_seed(&[164u8; 32]),
        Ed25519SigningKey::from_seed(&[165u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&issuer, &receiver, &stranger]);
    // The giver holds `READ` for everyone's objects; what it gives by name
    // reaches only its own.
    grant_requiring(
        &state,
        &issuer,
        admitted(&state, &issuer),
        &[("*", GrantScope::Any)],
        Vec::new(),
    );
    let state = std::sync::Arc::new(state);
    pass_read_on(&state, &issuer, &receiver, None).unwrap();

    let written = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint(&receiver),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        written.content.capabilities[0].scope,
        GrantScope::NamedOwners(vec![identity(&state, &issuer)])
    );
    let giver = identity(&state, &issuer);
    let other = identity(&state, &stranger);
    assert!(gate_admits(&state, &receiver, "own-giver", &giver, None));
    assert!(!gate_admits(&state, &receiver, "own-other", &other, None));
}

#[test]
fn a_giver_holding_the_capability_only_for_its_own_objects_passes_it_on_for_those() {
    ryeos_engine::skip_without_live_bundles!();
    let (issuer, receiver, stranger) = (
        Ed25519SigningKey::from_seed(&[166u8; 32]),
        Ed25519SigningKey::from_seed(&[167u8; 32]),
        Ed25519SigningKey::from_seed(&[168u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&issuer, &receiver, &stranger]);
    grant_requiring(
        &state,
        &issuer,
        admitted(&state, &issuer),
        &[("*", GrantScope::Own)],
        Vec::new(),
    );
    let state = std::sync::Arc::new(state);
    pass_read_on(&state, &issuer, &receiver, None).unwrap();
    let giver = identity(&state, &issuer);
    let other = identity(&state, &stranger);
    assert!(gate_admits(&state, &receiver, "own-giver-2", &giver, None));
    assert!(!gate_admits(&state, &receiver, "own-other-2", &other, None));
}

#[test]
fn a_pass_on_narrowed_to_a_resource_reaches_that_resource_and_not_another() {
    ryeos_engine::skip_without_live_bundles!();
    let (issuer, receiver) = (
        Ed25519SigningKey::from_seed(&[169u8; 32]),
        Ed25519SigningKey::from_seed(&[170u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&issuer, &receiver]);
    grant_requiring(
        &state,
        &issuer,
        admitted(&state, &issuer),
        &[("*", GrantScope::Any)],
        Vec::new(),
    );
    let state = std::sync::Arc::new(state);
    pass_read_on_for(
        &state,
        &issuer,
        &receiver,
        None,
        Some(vec!["p1".to_owned()]),
    )
    .unwrap();
    let giver = identity(&state, &issuer);
    assert!(gate_admits(&state, &receiver, "res-1", &giver, Some("p1")));
    assert!(!gate_admits(&state, &receiver, "res-2", &giver, Some("p2")));
}

#[test]
fn a_pass_on_wider_than_the_givers_resources_is_refused_naming_the_resource() {
    ryeos_engine::skip_without_live_bundles!();
    let (issuer, receiver) = (
        Ed25519SigningKey::from_seed(&[171u8; 32]),
        Ed25519SigningKey::from_seed(&[172u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&issuer, &receiver]);
    // The giver itself holds `READ` for the one resource `p1`.
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint(&issuer),
        &base64::engine::general_purpose::STANDARD.encode(issuer.public_key().raw_bytes()),
        &GrantContent {
            capabilities: vec![GrantCapability {
                resources: Some(vec!["p1".to_owned()]),
                ..GrantCapability::any("*")
            }],
            ..GrantContent::direct_any(identity(&state, &issuer), "narrow-giver", &[])
        },
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            issued: admitted(&state, &issuer),
            ..GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
    let state = std::sync::Arc::new(state);
    for asked in [None, Some(vec!["p1".to_owned(), "p2".to_owned()])] {
        match pass_read_on_for(&state, &issuer, &receiver, None, asked.clone()).unwrap_err() {
            crate::handler_error::HandlerError::Structured { code, body, .. } => {
                assert_eq!(code, "issuer_not_holding");
                assert_eq!(body["capability"], READ);
                assert_eq!(body["resources"], serde_json::json!(asked));
            }
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }
    pass_read_on_for(
        &state,
        &issuer,
        &receiver,
        None,
        Some(vec!["p1".to_owned()]),
    )
    .unwrap();
}
