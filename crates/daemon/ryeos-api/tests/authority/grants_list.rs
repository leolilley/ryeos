//! `identity.grants.list`: a holder at scope any lists every grant, a holder at
//! scope own only the grants of keys with its own owner, and a caller with no
//! verified key is refused.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::disclosure::{DisclosureClass, ServiceDisclosure};
use ryeos_node_runtime::identity::{AuthorizedKeyPrincipalClass, AuthorizedKeySubject, GrantTerms};
use serde_json::{Value, json};

const LIST_CAP: &str = "ryeos.execute.service.identity/grants/list";
const SERVICE_ITEM: &str =
    include_str!("../../../../../bundles/core/.ryeos/services/identity/grants/list.yaml");

fn key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[seed; 32])
}

fn typed(key: &Ed25519SigningKey) -> String {
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.public_key())
    )
}

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn encoded(key: &Ed25519SigningKey) -> String {
    base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
}

fn site() -> String {
    format!("site:{}", "c".repeat(64))
}

/// Write a local-client grant for `subject`.
fn grant(state: &AppState, subject: &Ed25519SigningKey, label: &str) {
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(subject),
        &encoded(subject),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            label,
            &["ryeos.execute.service.identity/grants/list".to_owned()],
        ),
        "2026-01-01T00:00:00Z",
        &passed_on(),
        state.identity.signing_key(),
    )
    .unwrap();
}

/// Terms of a grant some key passed on; listing reads them as written.
fn passed_on() -> GrantTerms {
    GrantTerms {
        issued: ryeos_node_runtime::identity::Issuance::passed_on(
            ryeos_node_runtime::grant_body::test_identity(),
            &"9".repeat(64),
        ),
        ..GrantTerms::for_tests()
    }
}

/// Write a remote-node grant for `subject`.
fn remote_node_grant(state: &AppState, subject: &Ed25519SigningKey, label: &str) {
    let origin = site();
    ryeos_node_runtime::identity::create_authorized_key_toml_for_subject(
        &state.config.authorized_keys_dir,
        &bare(subject),
        &encoded(subject),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            label,
            &["ryeos.fetch.item.read".to_owned()],
        ),
        "2026-01-01T00:00:00Z",
        &passed_on(),
        state.identity.signing_key(),
        AuthorizedKeySubject::RemoteNode {
            origin_site_id: &origin,
        },
    )
    .unwrap();
}

/// Pin a principal record rooted at `owner_key` that adds `added`, so
/// `added` resolves to the same owner by the record.
fn add_to_record_of(
    state: &mut AppState,
    owner_key: &Ed25519SigningKey,
    added: &Ed25519SigningKey,
) {
    let engine = Arc::make_mut(&mut state.engine);
    if engine.trust_store.succession().is_none() {
        engine.trust_store = engine.trust_store.clone().with_succession_chain(&[]);
    }
    engine.trust_store = engine.trust_store.clone().with_pinned_record_for_tests(
        ryeos_engine::trust::principal_pin_for_tests(owner_key, &[added]),
    );
}

fn node_key_context(state: &AppState) -> HandlerContext {
    let node_key =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    HandlerContext::new_with_authority(
        node_key.principal_id(),
        vec![LIST_CAP.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

/// A key that holds the capability at scope own through its stored grant, as a
/// member's key does: it reaches the grants of keys with its own owner.
fn member_context(state: &AppState, subject: &Ed25519SigningKey) -> HandlerContext {
    member_context_as(
        state,
        subject,
        AuthorizedKeyPrincipalClass::LocalClient,
        None,
    )
}

/// [`member_context`] for a key that arrives as `class`, forwarded from `origin`.
fn member_context_as(
    state: &AppState,
    subject: &Ed25519SigningKey,
    class: AuthorizedKeyPrincipalClass,
    origin: Option<String>,
) -> HandlerContext {
    let identity = ryeos_app::project_owner::owner_for(state, &typed(subject))
        .expect("the member's owner")
        .principal;
    HandlerContext::new_with_authority(typed(subject), Vec::new(), true, Some(class), origin)
        .with_caller_grant(Some(ryeos_runtime::grant_check::CallerGrant {
            identity: Some(identity),
            entries: vec![ryeos_runtime::grant_check::GrantEntry {
                capability: LIST_CAP.to_owned(),
                scope: ryeos_runtime::grant_check::Scope::Own,
                resources: None,
                conditions: ryeos_runtime::grant_check::Judged::Met,
                source: ryeos_runtime::grant_check::EntrySource::Direct,
            }],
        }))
}

/// A key that holds the capability at scope any, whoever it is.
fn holder_at_scope_any(subject: &Ed25519SigningKey) -> HandlerContext {
    HandlerContext::new_with_authority(
        typed(subject),
        vec![LIST_CAP.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

async fn list(state: &Arc<AppState>, ctx: HandlerContext, params: Value) -> anyhow::Result<Value> {
    ryeos_api::test_support::call_endpoint("identity.grants.list", params, ctx, state.clone()).await
}

fn fingerprints(answer: &Value) -> Vec<String> {
    answer["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| row["fingerprint"].as_str().expect("fingerprint").to_owned())
        .collect()
}

fn row<'a>(answer: &'a Value, subject: &Ed25519SigningKey) -> &'a Value {
    answer["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["fingerprint"] == json!(typed(subject)))
        .unwrap_or_else(|| panic!("no row for {}: {answer}", typed(subject)))
}

#[tokio::test]
async fn the_node_holder_lists_every_grant_including_a_revoked_one() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (first, second, revoked) = (key(11), key(12), key(13));
    grant(&state, &first, "first");
    grant(&state, &second, "second");
    grant(&state, &revoked, "revoked");
    ryeos_node_runtime::identity::revoke_authorized_key(
        &state.config.authorized_keys_dir,
        &bare(&revoked),
        "retired",
        "fp:operator-test",
        &state.identity,
    )
    .unwrap();
    let state = Arc::new(state);

    let answer = list(&state, node_key_context(&state), json!({}))
        .await
        .unwrap();
    assert_eq!(answer["schema"], "ryeos.read.identity.grants.list/v1");
    let listed = fingerprints(&answer);
    let mut sorted = listed.clone();
    sorted.sort();
    assert_eq!(listed, sorted, "rows are ordered by fingerprint");
    assert_eq!(answer["page"]["total"], json!(listed.len()));
    assert_eq!(row(&answer, &first)["state"], "current");
    assert_eq!(row(&answer, &first)["label"], "first");
    assert_eq!(row(&answer, &first)["principal_class"], "local_client");
    assert_eq!(row(&answer, &first)["issued"]["kind"], "passed_on");
    assert_eq!(row(&answer, &first)["expires_at"], "2100-01-01T00:00:00Z");
    assert_eq!(row(&answer, &first)["roles"], json!([]));
    assert_eq!(row(&answer, &second)["state"], "current");
    assert_eq!(row(&answer, &revoked)["state"], "revoked");
}

#[tokio::test]
async fn a_member_lists_its_own_grant_and_its_records_added_keys_only() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let (member, added, other) = (key(21), key(22), key(23));
    for (subject, label) in [(&member, "member"), (&added, "added"), (&other, "other")] {
        grant(&state, subject, label);
    }
    add_to_record_of(&mut state, &member, &added);
    let state = Arc::new(state);

    let answer = list(&state, member_context(&state, &member), json!({}))
        .await
        .unwrap();
    let mut expected = vec![typed(&member), typed(&added)];
    expected.sort();
    assert_eq!(fingerprints(&answer), expected);
    assert_eq!(answer["page"]["total"], 2);
    assert_eq!(row(&answer, &added)["label"], "added");

    // The added key speaks for the same owner, so it sees the same rows.
    let from_added = list(&state, member_context(&state, &added), json!({}))
        .await
        .unwrap();
    assert_eq!(fingerprints(&from_added), expected);

    // The key in no record sees its own grant alone.
    let alone = list(&state, member_context(&state, &other), json!({}))
        .await
        .unwrap();
    assert_eq!(fingerprints(&alone), vec![typed(&other)]);
    assert_eq!(alone["page"]["total"], 1);
}

#[tokio::test]
async fn another_members_grant_never_appears_and_never_moves_the_count() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (member, second) = (key(31), key(32));
    grant(&state, &member, "member");
    let state = Arc::new(state);

    let before = list(&state, member_context(&state, &member), json!({}))
        .await
        .unwrap();
    assert_eq!(before["page"]["total"], 1);

    grant(&state, &second, "second");
    let after = list(&state, member_context(&state, &member), json!({}))
        .await
        .unwrap();
    assert_eq!(fingerprints(&after), vec![typed(&member)]);
    assert_eq!(after["page"]["total"], before["page"]["total"]);
    assert!(
        !after.to_string().contains(&bare(&second)),
        "the second member's key reached the first: {after}"
    );
    // The revision of what the first member may see did not move either.
    assert_eq!(after["revision"], before["revision"]);

    let node_key = list(&state, node_key_context(&state), json!({}))
        .await
        .unwrap();
    assert!(fingerprints(&node_key).contains(&typed(&second)));
}

#[tokio::test]
async fn a_key_that_holds_the_capability_at_scope_any_lists_every_grant() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (holder, second, third) = (key(41), key(42), key(43));
    for (subject, label) in [(&holder, "holder"), (&second, "second"), (&third, "third")] {
        grant(&state, subject, label);
    }
    let state = Arc::new(state);

    // At scope any it reaches the grants of every owner.
    let answer = list(&state, holder_at_scope_any(&holder), json!({}))
        .await
        .unwrap();
    let listed = fingerprints(&answer);
    for subject in [&holder, &second, &third] {
        assert!(listed.contains(&typed(subject)), "{listed:?}");
    }
    // At scope own, the same key sees its own grant alone.
    let own = list(&state, member_context(&state, &holder), json!({}))
        .await
        .unwrap();
    assert_eq!(fingerprints(&own), vec![typed(&holder)]);
}

#[tokio::test]
async fn another_owners_revoked_grant_never_appears_and_never_moves_the_count() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (member, second) = (key(36), key(37));
    grant(&state, &member, "member");
    let state = Arc::new(state);

    let before = list(&state, member_context(&state, &member), json!({}))
        .await
        .unwrap();
    assert_eq!(before["page"]["total"], 1);

    // The second owner's grant is revoked, so only its tombstone in the
    // revocation ledger remains: the ledger path judges it on its own.
    grant(&state, &second, "second");
    ryeos_node_runtime::identity::revoke_authorized_key(
        &state.config.authorized_keys_dir,
        &bare(&second),
        "retired",
        "fp:operator-test",
        &state.identity,
    )
    .unwrap();

    let after = list(&state, member_context(&state, &member), json!({}))
        .await
        .unwrap();
    assert_eq!(fingerprints(&after), vec![typed(&member)]);
    assert_eq!(after["page"]["total"], before["page"]["total"]);
    assert_eq!(after["revision"], before["revision"]);
    assert!(
        !after.to_string().contains(&bare(&second)),
        "the revoked grant of another owner reached the member: {after}"
    );

    let node_key = list(&state, node_key_context(&state), json!({}))
        .await
        .unwrap();
    assert_eq!(row(&node_key, &second)["state"], "revoked");
}

#[tokio::test]
async fn a_remote_node_grant_is_listed_to_the_node_holder_only() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (member, peer) = (key(41), key(42));
    grant(&state, &member, "member");
    remote_node_grant(&state, &peer, "peer");
    let state = Arc::new(state);

    let node_key = list(&state, node_key_context(&state), json!({}))
        .await
        .unwrap();
    assert_eq!(row(&node_key, &peer)["principal_class"], "remote_node");
    assert_eq!(row(&node_key, &peer)["label"], "peer");

    let member_answer = list(&state, member_context(&state, &member), json!({}))
        .await
        .unwrap();
    assert!(!fingerprints(&member_answer).contains(&typed(&peer)));
}

#[tokio::test]
async fn a_row_names_the_roles_its_grant_holds() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let with_role = key(51);
    let plain = key(52);
    let mut content = ryeos_node_runtime::identity::GrantContent::for_tests(
        "with-role",
        &["ryeos.execute.service.identity/grants/list".to_owned()],
    );
    content.roles = vec!["reader".to_owned()];
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&with_role),
        &encoded(&with_role),
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .unwrap();
    grant(&state, &plain, "plain");
    let state = Arc::new(state);

    let answer = list(&state, node_key_context(&state), json!({}))
        .await
        .unwrap();
    assert_eq!(row(&answer, &with_role)["roles"], json!(["reader"]));
    assert_eq!(row(&answer, &plain)["roles"], json!([]));

    // The holder reads its own roles too.
    let own = list(&state, member_context(&state, &with_role), json!({}))
        .await
        .unwrap();
    assert_eq!(row(&own, &with_role)["roles"], json!(["reader"]));
}

#[tokio::test]
async fn a_key_the_node_holders_record_adds_and_its_forwarded_remote_get_the_principal_tier() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let node_key =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap()
            .signing_key()
            .clone();
    let (added, member) = (key(66), key(67));
    grant(&state, &added, "added");
    grant(&state, &member, "member");
    add_to_record_of(&mut state, &node_key, &added);
    let state = Arc::new(state);

    let item: Value = serde_yaml::from_str(SERVICE_ITEM).unwrap();
    let declared = ServiceDisclosure::parse(&item["disclosure"]).unwrap();
    // The answer as the caller receives it: the handler's rows shaped by the
    // tier the node's own disclosure judge gives that caller.
    let answer_for = |ctx: HandlerContext| {
        let state = Arc::clone(&state);
        let declared = declared.clone();
        async move {
            let class = ryeos_app::operator_authority::disclosure_class_for(&state, &ctx);
            let rows = list(&state, ctx, json!({})).await.unwrap();
            let shaped = ryeos_node_runtime::disclosure::shape_result(
                class,
                Some(&declared),
                rows,
                declared.bounds(),
            )
            .unwrap();
            (class, shaped)
        }
    };

    // The node's own key still lists every grant, with who granted it.
    let (class, everything) = answer_for(node_key_context(&state)).await;
    assert!(class.is_operator());
    assert_eq!(row(&everything, &member)["issued"]["kind"], "passed_on");
    assert_eq!(row(&everything, &added)["issued"]["kind"], "passed_on");

    let forwarded = member_context_as(
        &state,
        &added,
        AuthorizedKeyPrincipalClass::RemotePrincipal,
        Some(format!("site:{}", "c".repeat(64))),
    );
    for (who, ctx) in [
        ("the added key", member_context(&state, &added)),
        ("the added key forwarded as a remote principal", forwarded),
    ] {
        let (class, answer) = answer_for(ctx).await;
        assert_eq!(class, DisclosureClass::Principal, "{who}");
        let listed = fingerprints(&answer);
        assert!(listed.contains(&typed(&added)), "{who}: {answer}");
        assert!(
            !listed.contains(&typed(&member)),
            "{who} saw another owner's grant: {answer}"
        );
        assert!(
            listed.len() < fingerprints(&everything).len(),
            "{who} got every grant: {answer}"
        );
        assert_eq!(answer["page"]["total"], json!(listed.len()), "{who}");
        assert!(
            !answer.to_string().contains("\"issued\""),
            "{who} was shown who granted: {answer}"
        );
    }
}

#[tokio::test]
async fn the_principal_answer_leaves_out_the_granting_authority_and_the_key() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let member = key(61);
    grant(&state, &member, "member");
    let state = Arc::new(state);

    let whole = list(&state, member_context(&state, &member), json!({}))
        .await
        .unwrap();
    assert_eq!(row(&whole, &member)["issued"]["kind"], "passed_on");

    let item: Value = serde_yaml::from_str(SERVICE_ITEM).unwrap();
    let declared = ServiceDisclosure::parse(&item["disclosure"]).unwrap();
    let shaped = ryeos_node_runtime::disclosure::shape_result(
        DisclosureClass::Principal,
        Some(&declared),
        whole.clone(),
        declared.bounds(),
    )
    .unwrap();
    let text = shaped.to_string();
    for withheld in ["\"issued\"", "public_key", "passed_on"] {
        assert!(!text.contains(withheld), "{withheld} reached: {shaped}");
    }
    let shown = &shaped["rows"][0];
    for leaf in [
        "fingerprint",
        "label",
        "principal_class",
        "scopes",
        "created_at",
        "expires_at",
        "state",
    ] {
        assert!(!shown[leaf].is_null(), "{leaf} is missing: {shaped}");
    }
    assert_eq!(shaped["page"]["total"], 1);

    let full_tier = ryeos_node_runtime::disclosure::shape_result(
        DisclosureClass::Operator,
        Some(&declared),
        whole,
        declared.bounds(),
    )
    .unwrap();
    assert_eq!(full_tier["rows"][0]["issued"]["kind"], "passed_on");
}

#[tokio::test]
async fn a_keyless_caller_is_refused() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    for ctx in [
        HandlerContext::new(String::new(), vec![], false),
        HandlerContext::new(typed(&key(71)), vec![LIST_CAP.to_owned()], false),
    ] {
        assert!(list(&state, ctx, json!({})).await.is_err());
    }
}

#[tokio::test]
async fn rows_page_by_fingerprint_and_a_limit_out_of_range_is_refused() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    for seed in [81, 82, 83] {
        grant(&state, &key(seed), "paged");
    }
    let state = Arc::new(state);

    let node_key = || node_key_context(&state);
    let everything = list(&state, node_key(), json!({})).await.unwrap();
    let all = fingerprints(&everything);
    assert!(all.len() >= 3);

    let mut seen = Vec::new();
    let mut cursor = Value::Null;
    loop {
        let page = list(&state, node_key(), json!({"limit": 2, "cursor": cursor}))
            .await
            .unwrap();
        assert_eq!(page["page"]["total"], json!(all.len()));
        seen.extend(fingerprints(&page));
        match page["page"]["next_cursor"].as_str() {
            Some(next) => cursor = json!(next),
            None => break,
        }
    }
    assert_eq!(seen, all, "the pages together are the unpaged answer");

    for limit in [0, 201] {
        let error = list(&state, node_key(), json!({"limit": limit}))
            .await
            .unwrap_err();
        assert!(
            format!("{error:?}").contains("grants_limit_out_of_range"),
            "{error:?}"
        );
    }

    // A cursor issued to the node's own key is not one a member can present.
    let first = list(&state, node_key(), json!({"limit": 1})).await.unwrap();
    let member = key(81);
    let error = list(
        &state,
        member_context(&state, &member),
        json!({"cursor": first["page"]["next_cursor"]}),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{error:?}").contains("grants_list_cursor_invalid"),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_row_states_the_notice_the_data_period_and_the_recorded_end() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (plain, ending, unreadable) = (key(61), key(62), key(63));
    grant(&state, &plain, "plain");
    grant(&state, &ending, "ending");
    ryeos_node_runtime::identity::end_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&ending),
        Some(4_000_000_000),
        &ryeos_node_runtime::identity::AuthorizedBy::principal_request(&"9".repeat(64), None),
        &state.identity,
        |_| Ok(()),
    )
    .unwrap();
    let mut content = ryeos_node_runtime::identity::GrantContent::for_tests(
        "unreadable",
        &["ryeos.execute.service.identity/grants/list".to_owned()],
    );
    content.roles = vec!["not-installed".to_owned()];
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&unreadable),
        &encoded(&unreadable),
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .unwrap();
    let state = Arc::new(state);
    let answer = list(&state, node_key_context(&state), json!({}))
        .await
        .unwrap();

    // A grant naming no role asks for no notice and no data period; none is
    // recorded as an end.
    let plain_row = row(&answer, &plain);
    assert_eq!(plain_row["notice_before_end_days"], 0);
    assert_eq!(plain_row["data_period_days"], 0);
    assert_eq!(plain_row["ends_at"], json!(null));
    assert_eq!(plain_row["data_kept_until"], json!(null));
    // A recorded end is shown, and its data is kept until it plus the period.
    let ending_row = row(&answer, &ending);
    assert_eq!(ending_row["ends_at"], "2096-10-02T07:06:40Z");
    assert_eq!(ending_row["data_kept_until"], "2096-10-02T07:06:40Z");
    // A role that cannot be read leaves the terms unknown, never a guess.
    let unreadable_row = row(&answer, &unreadable);
    assert_eq!(unreadable_row["notice_before_end_days"], json!(null));
    assert_eq!(unreadable_row["data_period_days"], json!(null));
}

#[tokio::test]
async fn a_grant_past_its_end_still_lists_as_current_with_its_end_and_the_data_date() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ended = key(65);
    grant(&state, &ended, "ended");
    ryeos_node_runtime::identity::end_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&ended),
        Some(1_000_000_000),
        &ryeos_node_runtime::identity::AuthorizedBy::principal_request(&"9".repeat(64), None),
        &state.identity,
        |_| Ok(()),
    )
    .unwrap();
    let state = Arc::new(state);
    let answer = list(&state, node_key_context(&state), json!({}))
        .await
        .unwrap();
    // The row is present and its state stays `current` (a grant past its end
    // holds only its leaver roles; the end and the data date say so).
    let ended_row = row(&answer, &ended);
    assert_eq!(ended_row["state"], "current");
    assert_eq!(ended_row["ends_at"], "2001-09-09T01:46:40Z");
    assert_eq!(ended_row["data_kept_until"], "2001-09-09T01:46:40Z");
}

#[tokio::test]
async fn a_row_reads_the_notice_and_the_data_period_from_the_roles_now() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    let directory = state.config.app_root.join(".ryeos/node/roles");
    std::fs::create_dir_all(&directory).unwrap();
    let body = "capabilities: []\nexpiry_required: false\nnotice_before_end_days: 14\ndata_period_days: 30\nallow_short_notice_end: false\nleaver_role: none\n";
    std::fs::write(
        directory.join("member.yaml"),
        lillux::signature::sign_content(body, state.identity.signing_key(), "#", None),
    )
    .unwrap();
    let holder = key(64);
    let mut content = ryeos_node_runtime::identity::GrantContent::for_tests(
        "holder",
        &["ryeos.execute.service.identity/grants/list".to_owned()],
    );
    content.roles = vec!["member".to_owned()];
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&holder),
        &encoded(&holder),
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .unwrap();
    ryeos_node_runtime::identity::end_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&holder),
        Some(4_000_000_000),
        &ryeos_node_runtime::identity::AuthorizedBy::principal_request(&"9".repeat(64), None),
        &state.identity,
        |_| Ok(()),
    )
    .unwrap();
    let state = Arc::new(state);
    let answer = list(&state, node_key_context(&state), json!({}))
        .await
        .unwrap();
    let holder_row = row(&answer, &holder);
    assert_eq!(holder_row["notice_before_end_days"], 14);
    assert_eq!(holder_row["data_period_days"], 30);
    assert_eq!(holder_row["ends_at"], "2096-10-02T07:06:40Z");
    assert_eq!(holder_row["data_kept_until"], "2096-11-01T07:06:40Z");
}
