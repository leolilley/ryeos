//! Tests of the application rules: every refusal, the receipts, the ledger
//! order, recovery after a crash, and the rules that keep a bad inbox from
//! stopping a node.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use lillux::crypto::SigningKey;
use ryeos_node_runtime::identity::{WildcardPolicy, reconcile_authorized_key_toml_scopes};
use serde_json::{Value, json};

use super::*;
use crate::offline_operation::contract::genesis_ledger_head;
use crate::offline_operation::contract::{MAX_REQUEST_BYTES, SignedRefusal};
use crate::offline_operation::envelope::authorized_keys_dir;
use crate::offline_operation::facts::{
    FACT_POLICY_GENERATION, FACT_RESTART_INHIBITION, FACT_TRUST_REGISTRY,
};
use crate::offline_operation::host::BareHost;

struct Fixture {
    root: tempfile::TempDir,
    node: NodeIdentity,
    operator: SigningKey,
    store: Store,
}

fn fixture() -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let runtime = RuntimeRoot::new(root.path().to_path_buf());
    let node = NodeIdentity::create(&runtime.node_signing_key_path()).unwrap();
    let operator =
        lillux::crypto::create_signing_key(&runtime.operator_signing_key_path()).unwrap();
    node.write_public_identity(&ryeos_engine::trust::node_public_identity_path(root.path()))
        .unwrap();
    ryeos_node_runtime::operator_identity::test_support::write_operator_records_for_key(
        root.path(),
        node.signing_key(),
        &operator,
    );
    std::fs::create_dir_all(runtime.state()).unwrap();
    let store = Store::for_app_root(root.path());
    store.create_layout().unwrap();
    Fixture {
        root,
        node,
        operator,
        store,
    }
}

fn fingerprint(key: &SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
}

fn stamp(offset_secs: i64) -> String {
    lillux::time::iso8601_from_unix_secs(
        lillux::time::unix_secs_now()
            .checked_add_signed(offset_secs)
            .unwrap(),
    )
}

impl Fixture {
    fn path(&self) -> &Path {
        self.root.path()
    }

    fn facts(&self) -> NodeFacts {
        read_facts(self.path()).unwrap()
    }

    /// A body signed against the node's present facts, for the local operator.
    fn body(&self, operation: &str, arguments: Value) -> RequestBody {
        let facts = self.facts();
        let precondition = match lookup(operation) {
            Some(spec) => MANDATORY_FACTS
                .iter()
                .chain(spec.preconditions)
                .map(|fact| ((*fact).to_owned(), facts[*fact].clone()))
                .collect(),
            None => BTreeMap::new(),
        };
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: self.node.fingerprint().to_owned(),
            signer_fingerprint: fingerprint(&self.operator),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: operation.to_owned(),
            arguments,
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition,
            issued_at: stamp(-30),
            not_after: stamp(3600),
        }
    }

    fn restart_body(&self) -> RequestBody {
        self.body("node.allow-restart", json!({}))
    }

    fn sign(&self, body: RequestBody) -> SignedRequest {
        SignedRequest::sign(body, &self.operator).unwrap()
    }

    /// Put a request in the inbox under the digest of its bytes.
    fn drop_request(&self, request: &SignedRequest) -> String {
        let bytes = request.to_bytes().unwrap();
        self.drop_bytes(&bytes)
    }

    fn drop_bytes(&self, bytes: &[u8]) -> String {
        let name = lillux::sha256_hex(bytes);
        std::fs::write(self.store.inbox_dir().join(format!("{name}.json")), bytes).unwrap();
        name
    }

    fn drop_input(&self, bytes: &[u8]) -> String {
        let digest = lillux::sha256_hex(bytes);
        std::fs::write(
            self.store.inbox_dir().join(format!("{digest}.input")),
            bytes,
        )
        .unwrap();
        digest
    }

    fn run(&self) -> ApplyReport {
        apply_pending_offline_operations(self.path(), &BareHost).unwrap()
    }

    fn run_with(&self, options: &ApplyOptions) -> ApplyReport {
        apply_with_options(self.path(), &BareHost, options).unwrap()
    }

    fn refusals(&self) -> Vec<SignedRefusal> {
        self.store.refusals().unwrap()
    }

    fn ledger(&self) -> LedgerState {
        read_ledger(self.path()).unwrap()
    }

    fn inbox_names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.store.inbox_dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn only_refusal(&self) -> RefusalReason {
        let refusals = self.refusals();
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        refusals[0].body.reason
    }

    /// A remote-principal grant, returning its fingerprint, key and digest.
    fn remote_principal(
        &self,
        scopes: &[&str],
        site: &str,
        wildcard: WildcardPolicy,
    ) -> (SigningKey, String) {
        let key = lillux::crypto::generate_signing_key();
        let digest = self.write_grant(&key, scopes, site, wildcard);
        (key, digest)
    }

    fn write_grant(
        &self,
        key: &SigningKey,
        scopes: &[&str],
        site: &str,
        wildcard: WildcardPolicy,
    ) -> String {
        self.try_write_grant(key, scopes, site, wildcard).unwrap()
    }

    fn local_wildcard_grant(&self) {
        self.local_wildcard_grant_for(&lillux::crypto::generate_signing_key());
    }

    fn local_wildcard_grant_for(&self, key: &SigningKey) {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes());
        reconcile_authorized_key_toml_scopes(
            &authorized_keys_dir(self.path()),
            &fingerprint(key),
            &encoded,
            &["*".to_owned()],
            "local operator",
            "test",
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            &self.node,
            WildcardPolicy::AllowBootstrap,
            false,
            None,
            true,
        )
        .unwrap();
    }

    fn try_write_grant(
        &self,
        key: &SigningKey,
        scopes: &[&str],
        site: &str,
        wildcard: WildcardPolicy,
    ) -> anyhow::Result<String> {
        let fp = fingerprint(key);
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes());
        let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
        let directory = authorized_keys_dir(self.path());
        reconcile_authorized_key_toml_scopes(
            &directory,
            &fp,
            &encoded,
            &scopes,
            "remote operator",
            "test",
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            &self.node,
            wildcard,
            false,
            Some(site),
            true,
        )?;
        Ok(lillux::sha256_hex(&std::fs::read(
            directory.join(format!("{fp}.toml")),
        )?))
    }

    /// A grant constrained for `node.key.link` to the key's own fingerprint,
    /// recorded as asked for by `issuer` (a bare fingerprint).
    fn write_constrained_link_grant(&self, key: &SigningKey, issuer: &str) -> String {
        let fp = fingerprint(key);
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes());
        let directory = authorized_keys_dir(self.path());
        let terms = ryeos_node_runtime::identity::GrantTerms {
            authorized_by: ryeos_node_runtime::identity::AuthorizedBy::principal_request(
                issuer, None,
            ),
            offline_constraints: vec![ryeos_node_runtime::identity::OfflineConstraint {
                scope: LINK_SCOPE.to_owned(),
                argument: "/link/body/key".to_owned(),
                equals: format!("fp:{fp}"),
                max_uses: 1,
                not_after: Some(4_000_000_000),
            }],
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        };
        reconcile_authorized_key_toml_scopes(
            &directory,
            &fp,
            &encoded,
            &[LINK_SCOPE.to_owned()],
            "remote operator",
            "test",
            "2026-01-01T00:00:00Z",
            &terms,
            &self.node,
            WildcardPolicy::Reject,
            false,
            Some(SITE),
            true,
        )
        .unwrap();
        lillux::sha256_hex(&std::fs::read(directory.join(format!("{fp}.toml"))).unwrap())
    }

    fn remote_body(
        &self,
        key: &SigningKey,
        grant_digest: &str,
        site: &str,
        operation: &str,
    ) -> RequestBody {
        let mut body = self.body(operation, json!({}));
        body.signer_fingerprint = fingerprint(key);
        body.signer_grant_digest = Some(grant_digest.to_owned());
        body.signer_origin_site_id = Some(site.to_owned());
        body
    }
}

const RESTART_SCOPE: &str = "ryeos.offline.node.allow-restart";
const SITE: &str = "site:origin-a";

// ── The first-cut happy path ─────────────────────────────────────────────

#[test]
fn a_local_operators_request_is_applied_and_receipted() {
    let fx = fixture();
    let request = fx.sign(fx.restart_body());
    let digest = request.digest().unwrap();
    fx.drop_request(&request);
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    assert_eq!(report.applied[0].operation, "node.allow-restart");
    let state = fx.ledger();
    assert_eq!(state.last_sequence, 1);
    assert!(state.request_digests.contains(&digest));
    assert!(
        fx.inbox_names().is_empty(),
        "request is removed after its receipt"
    );
    assert!(fx.store.pending_digests().unwrap().is_empty());
    // The receipt is node-signed and carries the request it was applied under.
    let node =
        NodeIdentity::load(&RuntimeRoot::new(fx.path().to_path_buf()).node_signing_key_path())
            .unwrap();
    let receipt = Ledger::new(&fx.store, &node)
        .find_receipt(&state, &digest)
        .unwrap()
        .unwrap();
    receipt.verify(node.verifying_key()).unwrap();
    assert_eq!(receipt.body.request, request);
    assert_eq!(
        receipt.body.previous,
        genesis_ledger_head(node.fingerprint())
    );
}

#[test]
fn startup_reports_every_fact_and_the_ledger_head() {
    let fx = fixture();
    let report = fx.run();
    for fact in crate::offline_operation::facts::ALL_FACTS {
        assert!(report.facts.contains_key(*fact), "{fact}");
    }
    let lines = report.log_lines().join("\n");
    assert!(lines.contains("fact ledger_head="), "{lines}");
    assert!(lines.contains("fact init_completion=absent"), "{lines}");
}

#[test]
fn an_uninitialized_node_is_left_alone() {
    let root = tempfile::tempdir().unwrap();
    let report = apply_pending_offline_operations(root.path(), &BareHost).unwrap();
    assert_eq!(report.skipped, Some(Skipped::NotInitialized));
    assert!(!root.path().join(".ryeos").exists(), "nothing was created");
}

// ── Bounds and shape ─────────────────────────────────────────────────────

#[test]
fn an_oversized_document_is_refused_unread() {
    let fx = fixture();
    let name = "a".repeat(64);
    std::fs::write(
        fx.store.inbox_dir().join(format!("{name}.json")),
        vec![b' '; usize::try_from(MAX_REQUEST_BYTES).unwrap() + 1],
    )
    .unwrap();
    let report = fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::Malformed);
    assert_eq!(report.refused.len(), 1);
    assert!(fx.inbox_names().is_empty());
}

#[test]
fn a_document_that_is_not_a_request_is_refused() {
    let fx = fixture();
    fx.drop_bytes(b"{\"hello\": \"world\"}");
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::Malformed);
}

#[test]
fn a_request_not_named_by_its_digest_is_refused() {
    let fx = fixture();
    let request = fx.sign(fx.restart_body());
    let bytes = request.to_bytes().unwrap();
    std::fs::write(
        fx.store
            .inbox_dir()
            .join(format!("{}.json", "b".repeat(64))),
        bytes,
    )
    .unwrap();
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::Malformed);
    assert_eq!(fx.ledger().last_sequence, 0);
}

#[test]
fn an_inbox_of_twenty_junk_requests_is_cleared_without_stopping() {
    let fx = fixture();
    for index in 0..20_u8 {
        fx.drop_bytes(format!("{{\"junk\": {index}}}").as_bytes());
    }
    let report = fx.run();
    assert_eq!(report.refused.len(), 20);
    assert!(fx.inbox_names().is_empty());
    assert!(fx.refusals().len() <= crate::offline_operation::store::MAX_REFUSAL_RECEIPTS);
}

#[test]
fn only_digest_named_files_are_read_and_the_rest_is_ignored() {
    let fx = fixture();
    std::fs::write(fx.store.inbox_dir().join("notes.txt"), b"hello").unwrap();
    std::fs::write(fx.store.inbox_dir().join("request.json.tmp"), b"{}").unwrap();
    let report = fx.run();
    assert!(report.refused.is_empty());
    assert_eq!(fx.inbox_names(), ["notes.txt", "request.json.tmp"]);
}

// ── Envelope: node, signature, grant, scope ──────────────────────────────

#[test]
fn a_request_for_another_node_is_refused() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.node_fingerprint = "c".repeat(64);
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::WrongNode);
}

#[test]
fn an_unknown_signer_is_refused() {
    let fx = fixture();
    let stranger = lillux::crypto::generate_signing_key();
    let mut body = fx.restart_body();
    body.signer_fingerprint = fingerprint(&stranger);
    fx.drop_request(&SignedRequest::sign(body, &stranger).unwrap());
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::UnknownSigner);
}

#[test]
fn a_forged_signature_is_refused() {
    let fx = fixture();
    let mut request = fx.sign(fx.restart_body());
    request.body.arguments = json!({ "tampered": true });
    fx.drop_request(&request);
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::BadSignature);
}

#[test]
fn a_signature_by_another_key_under_the_operators_name_is_refused() {
    let fx = fixture();
    let forger = lillux::crypto::generate_signing_key();
    let request = SignedRequest::sign(fx.restart_body(), &forger).unwrap();
    fx.drop_request(&request);
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::BadSignature);
}

#[test]
fn an_unknown_operation_is_refused() {
    let fx = fixture();
    let body = fx.body("node.does-not-exist", json!({}));
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::UnknownOperation);
}

#[test]
fn a_remote_principal_with_the_exact_scope_is_applied() {
    let fx = fixture();
    let (key, grant) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let body = fx.remote_body(&key, &grant, SITE, "node.allow-restart");
    let request = SignedRequest::sign(body, &key).unwrap();
    fx.drop_request(&request);
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", fx.refusals());
}

#[test]
fn wildcard_grants_never_satisfy_an_offline_scope() {
    let fx = fixture();
    for scopes in [vec!["*"], vec!["ryeos.*"], vec!["ryeos.offline"]] {
        let key = lillux::crypto::generate_signing_key();
        let Ok(grant) = fx.try_write_grant(&key, &scopes, SITE, WildcardPolicy::AllowBootstrap)
        else {
            // A scope the grammar refuses cannot be granted at all.
            continue;
        };
        let body = fx.remote_body(&key, &grant, SITE, "node.allow-restart");
        fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
        let report = fx.run();
        assert!(report.applied.is_empty(), "{scopes:?}");
        assert!(
            fx.refusals()
                .iter()
                .any(|r| r.body.reason == RefusalReason::ScopeNotGranted),
            "{scopes:?}"
        );
    }
}

#[test]
fn a_grant_cannot_carry_a_wildcard_under_the_offline_prefix() {
    let fx = fixture();
    for scope in [
        "ryeos.offline.*",
        "ryeos.offline.node.*",
        "ryeos.offline.node.reset.*",
    ] {
        let key = lillux::crypto::generate_signing_key();
        for wildcard in [WildcardPolicy::Reject, WildcardPolicy::AllowBootstrap] {
            let error = fx
                .try_write_grant(&key, &[scope], SITE, wildcard)
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("wildcard"),
                "{scope}: {error:#}"
            );
        }
    }
}

#[test]
fn wildcard_grants_are_reported_at_startup() {
    let fx = fixture();
    // Remote grants refuse wildcards, so only a local grant can carry one.
    fx.local_wildcard_grant();
    let report = fx.run();
    assert_eq!(report.wildcard_grants.len(), 1);
    assert!(
        report.wildcard_grants[0]
            .operations
            .contains(&"node.allow-restart")
    );
}

#[test]
fn the_local_operators_own_wildcard_grant_is_not_reported() {
    let fx = fixture();
    fx.local_wildcard_grant_for(&fx.operator);
    let report = fx.run();
    assert!(
        report.wildcard_grants.is_empty(),
        "{:?}",
        report.wildcard_grants
    );
}

#[test]
fn a_remote_principal_without_the_scope_is_refused() {
    let fx = fixture();
    let (key, grant) = fx.remote_principal(
        &["ryeos.execute.service.remote/run"],
        SITE,
        WildcardPolicy::Reject,
    );
    let body = fx.remote_body(&key, &grant, SITE, "node.allow-restart");
    fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::ScopeNotGranted);
}

#[test]
fn a_grant_that_changed_after_signing_is_refused() {
    let fx = fixture();
    let (key, old_grant) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    // The grant is rewritten (a scope is added) after the request was signed.
    fx.write_grant(
        &key,
        &[RESTART_SCOPE, "ryeos.execute.service.remote/run"],
        SITE,
        WildcardPolicy::Reject,
    );
    let body = fx.remote_body(&key, &old_grant, SITE, "node.allow-restart");
    fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::GrantChanged);
}

#[test]
fn a_remote_request_without_a_grant_digest_is_refused() {
    let fx = fixture();
    let (key, grant) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let mut body = fx.remote_body(&key, &grant, SITE, "node.allow-restart");
    body.signer_grant_digest = None;
    body.signer_origin_site_id = None;
    fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::GrantChanged);
}

#[test]
fn a_request_naming_another_origin_site_is_refused() {
    let fx = fixture();
    let (key, grant) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let body = fx.remote_body(&key, &grant, "site:somewhere-else", "node.allow-restart");
    fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::OriginMismatch);
}

#[test]
fn a_remote_node_grant_may_not_sign() {
    let fx = fixture();
    let key = lillux::crypto::generate_signing_key();
    let fp = fingerprint(&key);
    let encoded = base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes());
    ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
        &authorized_keys_dir(fx.path()),
        &fp,
        &encoded,
        &[RESTART_SCOPE.to_owned()],
        "peer",
        "test",
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        SITE,
        fx.node.signing_key(),
    )
    .unwrap();
    let digest = lillux::sha256_hex(
        &std::fs::read(authorized_keys_dir(fx.path()).join(format!("{fp}.toml"))).unwrap(),
    );
    let body = fx.remote_body(&key, &digest, SITE, "node.allow-restart");
    fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::SignerClassNotPermitted);
}

fn registry_pin_arguments() -> Value {
    json!({
        "name": "pull-pub",
        "url": "http://127.0.0.1:7461",
        "node_fingerprint": format!("fp:{}", "ab".repeat(32)),
    })
}

#[test]
fn a_grant_without_the_exact_registry_scope_is_refused() {
    for (operation, arguments) in [
        ("node.registry.pin", registry_pin_arguments()),
        ("node.registry.unpin", json!({ "name": "pull-pub" })),
    ] {
        let fx = fixture();
        // A neighbouring offline scope is not the registry scope.
        let (key, grant) = fx.remote_principal(
            &["ryeos.offline.node.remote.pin"],
            SITE,
            WildcardPolicy::Reject,
        );
        let mut body = fx.remote_body(&key, &grant, SITE, operation);
        body.arguments = arguments;
        fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
        fx.run();
        assert_eq!(
            fx.only_refusal(),
            RefusalReason::ScopeNotGranted,
            "{operation}"
        );
    }
}

#[test]
fn an_authority_bearing_operation_is_not_delegable_by_default() {
    let fx = fixture();
    let scope = "ryeos.offline.node.policy-apply";
    let (key, grant) = fx.remote_principal(&[scope], SITE, WildcardPolicy::Reject);
    let mut body = fx.remote_body(&key, &grant, SITE, "node.policy-apply");
    body.arguments = json!({ "section": "external_content" });
    fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::NotDelegable);
}

#[test]
fn only_the_local_operator_may_reset_authorization() {
    let fx = fixture();
    let scope = "ryeos.offline.node.reset.authorization";
    let (key, grant) = fx.remote_principal(&[scope], SITE, WildcardPolicy::Reject);
    let body = fx.remote_body(&key, &grant, SITE, "node.reset.authorization");
    fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::LocalSignerOnly);
}

// ── Time ─────────────────────────────────────────────────────────────────

#[test]
fn an_expired_request_is_refused() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.issued_at = stamp(-10800);
    body.not_after = stamp(-7200);
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::Expired);
}

#[test]
fn a_request_from_the_future_is_refused() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.issued_at = stamp(1800);
    body.not_after = stamp(7200);
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::FromTheFuture);
}

#[test]
fn a_lifetime_beyond_a_day_is_refused() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.issued_at = stamp(-60);
    body.not_after = stamp(108000);
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::InvalidLifetime);
}

// ── Schema: arguments, inputs, facts, results ────────────────────────────

#[test]
fn unknown_arguments_are_refused() {
    let fx = fixture();
    let body = fx.body("node.allow-restart", json!({ "force": true }));
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::InvalidArguments);
}

#[test]
fn an_input_slot_the_operation_lacks_is_refused() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.inputs.insert("extra".into(), "d".repeat(64));
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::InvalidInputs);
}

#[test]
fn a_missing_required_input_slot_is_refused() {
    let fx = fixture();
    let mut body = fx.body(
        "node.policy-apply",
        json!({ "section": "external_content" }),
    );
    body.expected_result
        .insert("policy_generation".into(), "e".repeat(64));
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::InvalidInputs);
}

#[test]
fn a_request_must_pin_exactly_the_facts_its_operation_names() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.precondition.remove(FACT_RESTART_INHIBITION);
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::PreconditionFailed);
}

#[test]
fn a_result_fact_the_operation_cannot_report_is_refused() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.expected_result
        .insert("anything".into(), "f".repeat(64));
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::ExpectedResultMismatch);
}

#[test]
fn a_required_result_fact_must_be_pinned() {
    let fx = fixture();
    let mut body = fx.body(
        "node.policy-apply",
        json!({ "section": "external_content" }),
    );
    body.inputs.insert("policy".into(), "1".repeat(64));
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::ExpectedResultMismatch);
}

#[test]
fn the_handlers_result_is_checked_against_the_pinned_facts() {
    let result = json!({ "settings_digest": "a".repeat(64) });
    let mut expected = BTreeMap::new();
    expected.insert("settings_digest".to_owned(), "a".repeat(64));
    verify_expected(&expected, &result).unwrap();
    expected.insert("settings_digest".to_owned(), "b".repeat(64));
    assert_eq!(
        verify_expected(&expected, &result).unwrap_err().reason,
        RefusalReason::ExpectedResultMismatch
    );
    expected.clear();
    expected.insert("absent_fact".to_owned(), "a".repeat(64));
    assert!(verify_expected(&expected, &result).is_err());
}

// ── Replay, order and preconditions ──────────────────────────────────────

#[test]
fn a_request_in_the_ledger_is_refused_as_a_replay() {
    let fx = fixture();
    let request = fx.sign(fx.restart_body());
    fx.drop_request(&request);
    assert_eq!(fx.run().applied.len(), 1);
    fx.drop_request(&request);
    let report = fx.run();
    assert!(report.applied.is_empty());
    assert_eq!(fx.only_refusal(), RefusalReason::Replayed);
    assert_eq!(fx.ledger().last_sequence, 1);
}

#[test]
fn of_two_requests_signed_against_one_head_the_earlier_applies() {
    let fx = fixture();
    let mut early = fx.restart_body();
    early.issued_at = stamp(-600);
    let mut late = fx.restart_body();
    late.issued_at = stamp(-300);
    late.arguments = json!({});
    // Distinct documents: a different lifetime gives a different digest.
    late.not_after = stamp(7200);
    let early = fx.sign(early);
    let late = fx.sign(late);
    fx.drop_request(&late);
    fx.drop_request(&early);
    let report = fx.run();
    assert_eq!(report.applied.len(), 1);
    assert_eq!(report.applied[0].request_digest, early.digest().unwrap());
    assert_eq!(fx.only_refusal(), RefusalReason::StaleLedgerHead);
}

#[test]
fn a_request_signed_against_a_head_not_yet_reached_waits() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.precondition
        .insert("ledger_head".into(), "9".repeat(64));
    let request = fx.sign(body);
    let name = fx.drop_request(&request);
    let report = fx.run();
    assert!(report.applied.is_empty() && report.refused.is_empty());
    assert_eq!(report.waiting, 1);
    assert_eq!(fx.inbox_names(), [format!("{name}.json")]);
}

#[test]
fn a_waiting_request_is_refused_once_it_expires() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.precondition
        .insert("ledger_head".into(), "9".repeat(64));
    body.issued_at = stamp(-5400);
    body.not_after = stamp(-1800);
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::Expired);
}

#[test]
fn a_changed_fact_refuses_the_request() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.precondition
        .insert(FACT_RESTART_INHIBITION.into(), "7".repeat(64));
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::PreconditionFailed);
    assert_eq!(fx.ledger().last_sequence, 0);
}

/// A `node.trust.pin` body for `key`, pinned to the node's present facts, and
/// the trust document it names as its `signer` input.
fn trust_pin_body(fx: &Fixture, key: &SigningKey) -> (RequestBody, Vec<u8>) {
    let document = ryeos_engine::trust::PublisherTrustDoc {
        public_key: format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes())
        ),
        fingerprint: fingerprint(key),
        owner: "stale-registry-test".to_owned(),
    }
    .to_toml()
    .into_bytes();
    let mut body = fx.body(
        "node.trust.pin",
        json!({ "role": "project_author", "spaces": [], "kinds": [], "projects": ["own:p"] }),
    );
    body.inputs
        .insert("signer".into(), lillux::sha256_hex(&document));
    (body, document)
}

#[test]
fn a_trust_request_pinned_to_an_older_registry_is_refused() {
    let fx = fixture();
    fx.node
        .write_public_identity(&ryeos_engine::trust::node_public_identity_path(fx.path()))
        .unwrap();
    let first = SigningKey::generate(&mut rand::rngs::OsRng);
    let second = SigningKey::generate(&mut rand::rngs::OsRng);
    let before = fx.facts()[FACT_TRUST_REGISTRY].clone();

    let (body, document) = trust_pin_body(&fx, &first);
    fx.drop_input(&document);
    fx.drop_request(&fx.sign(body));
    assert_eq!(fx.run().applied.len(), 1, "the first pin applies");
    assert_ne!(
        fx.facts()[FACT_TRUST_REGISTRY],
        before,
        "pinning changes the registry digest"
    );

    // A request that still pins the registry as it was before that change.
    let (mut stale, document) = trust_pin_body(&fx, &second);
    stale
        .precondition
        .insert(FACT_TRUST_REGISTRY.into(), before);
    fx.drop_input(&document);
    fx.drop_request(&fx.sign(stale));
    fx.run();

    assert_eq!(fx.only_refusal(), RefusalReason::PreconditionFailed);
    let registry = ryeos_engine::trust::TrustStore::load_node_registry(fx.path()).unwrap();
    assert!(registry.signer(&fingerprint(&first)).is_some());
    assert!(
        registry.signer(&fingerprint(&second)).is_none(),
        "a stale request must not change the registry"
    );
}

/// An Operator-role signer holds no authority to create another: pinning an
/// Operator signer is `local_signer_only`, so a key that is an active Operator
/// signer and holds a grant naming the pin scope is still refused, and the
/// registry gains nothing.
#[test]
fn an_operator_signer_cannot_pin_a_second_one() {
    let fx = fixture();
    fx.node
        .write_public_identity(&ryeos_engine::trust::node_public_identity_path(fx.path()))
        .unwrap();
    let scope = "ryeos.offline.node.trust.pin";
    let (signer, grant) = fx.remote_principal(&[scope], SITE, WildcardPolicy::Reject);
    let operator_pin = |fx: &Fixture, key: &SigningKey| {
        let (mut body, document) = trust_pin_body(fx, key);
        body.arguments = json!({ "role": "operator", "spaces": [], "kinds": [], "projects": [] });
        (body, document)
    };

    // The configured operator pins the first Operator signer.
    let (body, document) = operator_pin(&fx, &signer);
    fx.drop_input(&document);
    fx.drop_request(&fx.sign(body));
    assert_eq!(
        fx.run().applied.len(),
        1,
        "the local operator's pin applies"
    );
    let registry = ryeos_engine::trust::TrustStore::load_node_registry(fx.path()).unwrap();
    assert_eq!(
        registry.signer(&fingerprint(&signer)).unwrap().role,
        ryeos_engine::trust::SignerRole::Operator
    );

    // That signer, signing under its own grant, cannot pin a second.
    let second = SigningKey::generate(&mut rand::rngs::OsRng);
    let (mut body, document) = operator_pin(&fx, &second);
    body.signer_fingerprint = fingerprint(&signer);
    body.signer_grant_digest = Some(grant);
    body.signer_origin_site_id = Some(SITE.to_owned());
    fx.drop_input(&document);
    fx.drop_request(&SignedRequest::sign(body, &signer).unwrap());
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::LocalSignerOnly);
    let registry = ryeos_engine::trust::TrustStore::load_node_registry(fx.path()).unwrap();
    assert!(
        registry.signer(&fingerprint(&second)).is_none(),
        "a refused request must not change the registry"
    );
}

// ── A stopped signer's grants ────────────────────────────────────────────

/// Pin `key` in the trust registry through `node.trust.pin`.
fn pin_signer(fx: &Fixture, key: &SigningKey) {
    let (body, document) = trust_pin_body(fx, key);
    fx.drop_input(&document);
    fx.drop_request(&fx.sign(body));
    assert_eq!(fx.run().applied.len(), 1, "the pin applies");
}

/// A grant for `key` recorded as granted by `granter` (a bare fingerprint).
fn write_grant_granted_by(fx: &Fixture, key: &SigningKey, granter: &str) -> String {
    let fp = fingerprint(key);
    let encoded = base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes());
    let directory = authorized_keys_dir(fx.path());
    reconcile_authorized_key_toml_scopes(
        &directory,
        &fp,
        &encoded,
        &[RESTART_SCOPE.to_owned()],
        "delegate",
        granter,
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &fx.node,
        WildcardPolicy::Reject,
        false,
        Some(SITE),
        true,
    )
    .unwrap();
    lillux::sha256_hex(&std::fs::read(directory.join(format!("{fp}.toml"))).unwrap())
}

fn trust_stop_request(fx: &Fixture, operation: &str, key_fp: &str) -> SignedRequest {
    fx.sign(fx.body(operation, json!({ "fingerprint": key_fp })))
}

fn stop_receipt(fx: &Fixture, request: &SignedRequest) -> Value {
    let digest = request.digest().unwrap();
    fx.drop_request(request);
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    Ledger::new(&fx.store, &fx.node)
        .find_receipt(&fx.ledger(), &digest)
        .unwrap()
        .unwrap()
        .body
        .result
}

fn grant_state(fx: &Fixture, key_fp: &str) -> Option<ryeos_node_runtime::identity::GrantFileState> {
    ryeos_node_runtime::identity::inspect_authorized_keys(&authorized_keys_dir(fx.path()), &fx.node)
        .unwrap()
        .into_iter()
        .find(|entry| entry.name == key_fp)
        .map(|entry| entry.state)
}

fn tombstoned(fx: &Fixture, grant_digest: &str) -> bool {
    ryeos_node_runtime::grant_revocation::read_tombstone(
        &ryeos_node_runtime::grant_revocation::revocations_dir(&authorized_keys_dir(fx.path())),
        grant_digest,
        &fx.node,
    )
    .unwrap()
    .is_some()
}

fn signer_status(fx: &Fixture, key_fp: &str) -> ryeos_engine::trust::SignerStatus {
    ryeos_engine::trust::TrustStore::load_node_registry(fx.path())
        .unwrap()
        .signer(key_fp)
        .unwrap()
        .status
}

#[test]
fn trust_revoke_revokes_the_signers_grants() {
    let fx = fixture();
    let signer = lillux::crypto::generate_signing_key();
    let delegate = lillux::crypto::generate_signing_key();
    let signer_fp = fingerprint(&signer);
    let delegate_fp = fingerprint(&delegate);
    pin_signer(&fx, &signer);
    let signer_grant = fx.write_grant(&signer, &[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let delegate_grant = write_grant_granted_by(&fx, &delegate, &signer_fp);

    let receipt = stop_receipt(
        &fx,
        &trust_stop_request(&fx, "node.trust.revoke", &signer_fp),
    );

    assert_eq!(
        signer_status(&fx, &signer_fp),
        ryeos_engine::trust::SignerStatus::Revoked
    );
    assert!(
        grant_state(&fx, &signer_fp).is_none(),
        "the signer's grant is gone"
    );
    assert!(
        grant_state(&fx, &delegate_fp).is_none(),
        "its delegate's grant is gone"
    );
    assert!(tombstoned(&fx, &signer_grant));
    assert!(tombstoned(&fx, &delegate_grant));
    let revoked = receipt["grants_revoked"].as_array().unwrap();
    assert_eq!(revoked.len(), 2, "{receipt}");
    assert_eq!(revoked[0]["fingerprint"], signer_fp);
    assert_eq!(revoked[1]["fingerprint"], delegate_fp);
    assert_eq!(revoked[1]["cascaded_from"], signer_fp);
    assert!(receipt.get("no_admitted_operator").is_none());
}

#[test]
fn trust_revoke_of_a_signer_with_no_grant_ends_nothing() {
    let fx = fixture();
    let signer = lillux::crypto::generate_signing_key();
    let signer_fp = fingerprint(&signer);
    pin_signer(&fx, &signer);

    let receipt = stop_receipt(
        &fx,
        &trust_stop_request(&fx, "node.trust.revoke", &signer_fp),
    );

    assert_eq!(receipt["grants_revoked"], json!([]));
    assert_eq!(
        signer_status(&fx, &signer_fp),
        ryeos_engine::trust::SignerStatus::Revoked
    );
}

#[test]
fn trust_retire_ends_own_grant_and_keeps_delegates() {
    let fx = fixture();
    let signer = lillux::crypto::generate_signing_key();
    let delegate = lillux::crypto::generate_signing_key();
    let signer_fp = fingerprint(&signer);
    let delegate_fp = fingerprint(&delegate);
    pin_signer(&fx, &signer);
    let signer_grant = fx.write_grant(&signer, &[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    write_grant_granted_by(&fx, &delegate, &signer_fp);

    let receipt = stop_receipt(
        &fx,
        &trust_stop_request(&fx, "node.trust.retire", &signer_fp),
    );

    assert_eq!(
        signer_status(&fx, &signer_fp),
        ryeos_engine::trust::SignerStatus::Retired
    );
    assert!(
        grant_state(&fx, &signer_fp).is_none(),
        "the retired key's grant is gone"
    );
    assert!(tombstoned(&fx, &signer_grant));
    assert_eq!(
        receipt["grants_revoked"].as_array().unwrap().len(),
        1,
        "{receipt}"
    );
    // The delegate still acts: its grant is current and it can apply an
    // operation its scope covers.
    assert!(matches!(
        grant_state(&fx, &delegate_fp),
        Some(ryeos_node_runtime::identity::GrantFileState::Current(_))
    ));
    let mut body = fx.remote_body(
        &delegate,
        &delegate_grant_digest(&fx, &delegate_fp),
        SITE,
        "node.allow-restart",
    );
    body.arguments = json!({});
    fx.drop_request(&SignedRequest::sign(body, &delegate).unwrap());
    assert_eq!(
        fx.run().applied.len(),
        1,
        "the delegate still applies its operation"
    );
}

fn delegate_grant_digest(fx: &Fixture, key_fp: &str) -> String {
    lillux::sha256_hex(
        &std::fs::read(authorized_keys_dir(fx.path()).join(format!("{key_fp}.toml"))).unwrap(),
    )
}

#[test]
fn trust_revoke_of_the_operator_says_no_admitted_operator_remains() {
    let fx = fixture();
    let operator_fp = fingerprint(&fx.operator);
    fx.local_wildcard_grant_for(&fx.operator);
    assert!(grant_state(&fx, &operator_fp).is_some());

    let receipt = stop_receipt(
        &fx,
        &trust_stop_request(&fx, "node.trust.revoke", &operator_fp),
    );

    assert!(
        grant_state(&fx, &operator_fp).is_none(),
        "the operator's grant is gone"
    );
    let warning = receipt["no_admitted_operator"].as_str().unwrap();
    assert!(
        warning.contains("no admitted operator key remains"),
        "{warning}"
    );
}

#[test]
fn trust_revoke_rerun_after_grants_ended_converges() {
    // A crash after the grants ended and before the registry event: the
    // grants are tombstoned, the signer is still active. The rerun ends
    // nothing more and writes the event.
    let fx = fixture();
    let signer = lillux::crypto::generate_signing_key();
    let signer_fp = fingerprint(&signer);
    pin_signer(&fx, &signer);
    let signer_grant = fx.write_grant(&signer, &[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let operator_fp = fingerprint(&fx.operator);
    crate::signer_grants::end_signer_grants(
        &authorized_keys_dir(fx.path()),
        &fx.node,
        &signer_fp,
        crate::signer_grants::SignerStop::Revoked,
        &operator_fp,
        &"c".repeat(64),
    )
    .unwrap();
    assert!(tombstoned(&fx, &signer_grant));
    assert_eq!(
        signer_status(&fx, &signer_fp),
        ryeos_engine::trust::SignerStatus::Active
    );

    let receipt = stop_receipt(
        &fx,
        &trust_stop_request(&fx, "node.trust.revoke", &signer_fp),
    );

    assert_eq!(receipt["grants_revoked"], json!([]));
    assert_eq!(
        signer_status(&fx, &signer_fp),
        ryeos_engine::trust::SignerStatus::Revoked
    );
}

#[test]
fn trust_revoke_of_an_unknown_signer_ends_no_grant() {
    let fx = fixture();
    let stranger = lillux::crypto::generate_signing_key();
    let stranger_fp = fingerprint(&stranger);
    fx.write_grant(&stranger, &[RESTART_SCOPE], SITE, WildcardPolicy::Reject);

    fx.drop_request(&trust_stop_request(&fx, "node.trust.revoke", &stranger_fp));
    let report = fx.run();

    assert!(report.applied.is_empty(), "{:?}", report.stopped);
    assert!(
        grant_state(&fx, &stranger_fp).is_some(),
        "a refused registry change must leave the grant alone"
    );
}

#[test]
fn each_application_pins_the_head_the_last_one_left() {
    let fx = fixture();
    let first = fx.sign(fx.restart_body());
    fx.drop_request(&first);
    fx.run();
    let second = fx.sign(fx.restart_body());
    assert_ne!(
        first.body.precondition["ledger_head"],
        second.body.precondition["ledger_head"]
    );
    fx.drop_request(&second);
    assert_eq!(fx.run().applied.len(), 1);
    assert_eq!(fx.ledger().last_sequence, 2);
}

// ── Inputs ───────────────────────────────────────────────────────────────

fn policy_apply_body(fx: &Fixture, input: &[u8]) -> RequestBody {
    let mut body = fx.body(
        "node.policy-apply",
        json!({ "section": "external_content" }),
    );
    body.inputs
        .insert("policy".into(), lillux::sha256_hex(input));
    body.expected_result
        .insert("policy_generation".into(), "e".repeat(64));
    assert!(body.precondition.contains_key(FACT_POLICY_GENERATION));
    body
}

#[test]
fn a_missing_input_is_refused() {
    let fx = fixture();
    let body = policy_apply_body(&fx, b"schema: 1");
    fx.drop_request(&fx.sign(body));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::InputMissing);
}

#[test]
fn an_input_that_does_not_hash_to_its_pin_is_refused() {
    let fx = fixture();
    let body = policy_apply_body(&fx, b"schema: 1");
    fx.drop_request(&fx.sign(body));
    // Another file under the pinned digest's name.
    let digest = lillux::sha256_hex(b"schema: 1");
    std::fs::write(
        fx.store.inbox_dir().join(format!("{digest}.input")),
        b"schema: 2",
    )
    .unwrap();
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::InputMismatch);
    assert!(
        fx.inbox_names().is_empty(),
        "a refused request's inputs go with it"
    );
}

#[test]
fn an_oversized_input_is_refused_without_being_read() {
    let fx = fixture();
    let big = vec![b'x'; 256 * 1024 + 1];
    let body = policy_apply_body(&fx, &big);
    fx.drop_request(&fx.sign(body));
    fx.drop_input(&big);
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::InputOversized);
    assert!(fx.inbox_names().is_empty());
}

// ── Handler failure, the stuck exit and the time bound ───────────────────

#[test]
fn a_handler_that_keeps_failing_is_stuck_after_three_startups() {
    let fx = fixture();
    // No runtime state exists, so the replay-index reset cannot run.
    let request = fx.sign(fx.body("node.reset.replay-indexes", json!({})));
    let digest = request.digest().unwrap();
    fx.drop_request(&request);
    for attempt in 1..=2 {
        let report = fx.run();
        assert!(
            matches!(report.stopped, Some(StopReason::HandlerFailed { .. })),
            "attempt {attempt}: {:?}",
            report.stopped
        );
        // An ordinary failure leaves no intent record, only its count.
        assert!(fx.store.load_pending(&digest).unwrap().is_none());
        assert_eq!(fx.store.attempts(&digest), attempt);
        assert!(fx.refusals().is_empty());
    }
    let report = fx.run();
    assert_eq!(report.refused.len(), 1);
    assert_eq!(fx.only_refusal(), RefusalReason::Stuck);
    // The refusal says the handler had begun, so its effect may have landed.
    assert!(
        fx.refusals()[0].body.detail.contains("may have landed"),
        "{}",
        fx.refusals()[0].body.detail
    );
    assert!(fx.inbox_names().is_empty());
    assert!(fx.store.pending_digests().unwrap().is_empty());
    assert_eq!(
        fx.store.attempts(&digest),
        0,
        "the counter goes with the request"
    );
    assert_eq!(
        fx.ledger().last_sequence,
        0,
        "a stuck request leaves no receipt"
    );
}

#[test]
fn a_node_that_died_inside_a_handler_three_times_is_stuck() {
    let fx = fixture();
    let request = fx.sign(fx.body("node.reset.replay-indexes", json!({})));
    let digest = request.digest().unwrap();
    let name = fx.drop_request(&request);
    // Three earlier startups began the request and never came back.
    fx.store
        .save_pending(&Pending {
            request_digest: digest.clone(),
            inbox_name: name,
            request,
            phase: Phase::Running,
            measured_preconditions: BTreeMap::new(),
            result: None,
            discarded_grant_digests: Vec::new(),
            started_at: "2026-10-28T00:00:00Z".to_owned(),
        })
        .unwrap();
    fx.store
        .record_attempts(&digest, MAX_STARTUP_ATTEMPTS)
        .unwrap();
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::Stuck);
    assert!(fx.store.pending_digests().unwrap().is_empty());
}

#[test]
fn application_stops_at_a_request_boundary_when_time_is_up() {
    let fx = fixture();
    fx.drop_request(&fx.sign(fx.restart_body()));
    let report = fx.run_with(&ApplyOptions {
        time_budget: Duration::ZERO,
        ..ApplyOptions::default()
    });
    assert_eq!(report.stopped, Some(StopReason::TimeBudget));
    assert!(report.applied.is_empty());
    assert_eq!(
        fx.inbox_names().len(),
        1,
        "the request waits for the next startup"
    );
    assert_eq!(fx.run().applied.len(), 1);
}

#[test]
fn a_held_state_lock_skips_application_without_failing_startup() {
    let fx = fixture();
    let _held =
        StateLock::acquire(&default_lock_path(fx.path())).expect("hold the node's state lock");
    let report = fx.run_with(&ApplyOptions {
        lock_timeout: Duration::from_millis(50),
        ..ApplyOptions::default()
    });
    assert!(matches!(report.skipped, Some(Skipped::LockHeld(_))));
}

// ── Crash recovery ───────────────────────────────────────────────────────

#[test]
fn a_node_that_died_after_the_effect_writes_the_receipt_without_rerunning_it() {
    let fx = fixture();
    // The replay-index reset fails on this node, so reaching a receipt proves
    // the handler was not run again.
    let request = fx.sign(fx.body("node.reset.replay-indexes", json!({})));
    let digest = request.digest().unwrap();
    let name = fx.drop_request(&request);
    fx.store
        .save_pending(&Pending {
            request_digest: digest.clone(),
            inbox_name: name,
            request: request.clone(),
            phase: Phase::Committed,
            measured_preconditions: BTreeMap::new(),
            result: Some(json!({ "done": true })),
            discarded_grant_digests: Vec::new(),
            started_at: "2026-10-28T00:00:00Z".to_owned(),
        })
        .unwrap();
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    let state = fx.ledger();
    let node = &fx.node;
    let receipt = Ledger::new(&fx.store, node)
        .find_receipt(&state, &digest)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.body.result, json!({ "done": true }));
    assert!(fx.inbox_names().is_empty());
    assert!(fx.store.pending_digests().unwrap().is_empty());
}

#[test]
fn a_node_that_died_after_the_receipt_only_cleans_up() {
    let fx = fixture();
    let request = fx.sign(fx.restart_body());
    let digest = request.digest().unwrap();
    let name = fx.drop_request(&request);
    // Applied once; then the clean-up is undone as if the node died before it.
    assert_eq!(fx.run().applied.len(), 1);
    fx.drop_bytes(&request.to_bytes().unwrap());
    fx.store
        .save_pending(&Pending {
            request_digest: digest,
            inbox_name: name,
            request,
            phase: Phase::Committed,
            measured_preconditions: BTreeMap::new(),
            result: Some(json!({})),
            discarded_grant_digests: Vec::new(),
            started_at: "2026-10-28T00:00:00Z".to_owned(),
        })
        .unwrap();
    let report = fx.run();
    assert!(report.applied.is_empty() && report.refused.is_empty());
    assert_eq!(fx.ledger().last_sequence, 1, "no second receipt");
    assert!(fx.inbox_names().is_empty());
}

#[test]
fn a_node_that_died_inside_the_handler_reruns_it_against_changed_facts() {
    let fx = fixture();
    let request = fx.sign(fx.restart_body());
    let digest = request.digest().unwrap();
    let name = fx.drop_request(&request);
    // The facts the request pinned no longer hold (the handler had begun
    // changing them), but the application it continues passed them already.
    let mut measured = BTreeMap::new();
    measured.insert(FACT_RESTART_INHIBITION.to_owned(), "7".repeat(64));
    fx.store
        .save_pending(&Pending {
            request_digest: digest.clone(),
            inbox_name: name,
            request,
            phase: Phase::Running,
            measured_preconditions: measured,
            result: None,
            discarded_grant_digests: Vec::new(),
            started_at: "2026-10-28T00:00:00Z".to_owned(),
        })
        .unwrap();
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    assert!(fx.ledger().request_digests.contains(&digest));
}

// ── The authorization reset ──────────────────────────────────────────────

fn reset_request(fx: &Fixture) -> SignedRequest {
    fx.sign(fx.body("node.reset.authorization", json!({})))
}

#[test]
fn the_authorization_reset_lists_every_discarded_grant_in_its_receipt() {
    let fx = fixture();
    let (_a, grant_a) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let (_b, grant_b) = fx.remote_principal(
        &["ryeos.execute.service.remote/run"],
        "site:origin-b",
        WildcardPolicy::Reject,
    );
    let request = reset_request(&fx);
    let digest = request.digest().unwrap();
    fx.drop_request(&request);
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    assert_eq!(
        report.stopped,
        Some(StopReason::AuthorityBearingApplied(
            "node.reset.authorization".to_owned()
        ))
    );
    let state = fx.ledger();
    let receipt = Ledger::new(&fx.store, &fx.node)
        .find_receipt(&state, &digest)
        .unwrap()
        .unwrap();
    let mut listed = receipt.body.discarded_grant_digests.clone();
    listed.sort();
    let mut want = vec![grant_a, grant_b];
    want.sort();
    assert_eq!(listed, want);
    // Only the local operator's grant remains.
    let directory = authorized_keys_dir(fx.path());
    let remaining: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(remaining, [format!("{}.toml", fingerprint(&fx.operator))]);
    let kept = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint(&fx.operator),
        &directory,
        &fx.node,
    )
    .unwrap()
    .unwrap();
    assert_eq!(kept.scopes, ["*"]);
    assert!(
        !directory
            .parent()
            .unwrap()
            .join(".authorized_keys.offline-reset")
            .exists()
    );
}

#[test]
fn the_receipt_is_in_the_ledger_before_the_grants_are_swapped() {
    let fx = fixture();
    let (_a, grant) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let request = reset_request(&fx);
    let digest = request.digest().unwrap();
    let name = fx.drop_request(&request);
    // The node died after the receipt and before the swap.
    let ledger = Ledger::new(&fx.store, &fx.node);
    let state = ledger.load().unwrap();
    ledger
        .append(
            &state,
            ReceiptDraft {
                request: request.clone(),
                measured_preconditions: BTreeMap::new(),
                result: json!({ "effect": "follows this receipt" }),
                discarded_grant_digests: vec![grant],
            },
        )
        .unwrap();
    fx.store
        .save_pending(&Pending {
            request_digest: digest.clone(),
            inbox_name: name,
            request,
            phase: Phase::Receipted,
            measured_preconditions: BTreeMap::new(),
            result: None,
            discarded_grant_digests: Vec::new(),
            started_at: "2026-10-28T00:00:00Z".to_owned(),
        })
        .unwrap();
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    assert_eq!(
        fx.ledger().last_sequence,
        1,
        "the swap is completed under the receipt already written"
    );
    let remaining = std::fs::read_dir(authorized_keys_dir(fx.path()))
        .unwrap()
        .count();
    assert_eq!(remaining, 1);
}

#[test]
fn an_alone_operation_waits_behind_anything_applied_before_it() {
    let fx = fixture();
    let request = reset_request(&fx);
    let digest = request.digest().unwrap();
    let candidate = Candidate {
        name: digest.clone(),
        bytes: request.to_bytes().unwrap(),
        digest,
        request,
    };
    let lock = StateLock::acquire(&default_lock_path(fx.path())).unwrap();
    let applier = Applier {
        app_root: fx.path(),
        host: &BareHost,
        node: &fx.node,
        store: &fx.store,
        lock: &lock,
        clock: lillux::time::unix_secs_now,
        bumped: RefCell::new(BTreeMap::new()),
        notes: RefCell::new(Vec::new()),
    };
    let state = applier.ledger().load().unwrap();
    let attempt = applier
        .attempt(&state, &candidate, &InputSource::Inbox, None, 1)
        .unwrap();
    assert!(matches!(attempt, Attempt::Deferred));
    assert!(
        fx.store.pending_digests().unwrap().is_empty(),
        "a deferred request leaves no trace"
    );
}

// ── Refusal receipts ─────────────────────────────────────────────────────

#[test]
fn the_same_bad_request_dropped_again_raises_a_count() {
    let fx = fixture();
    let mut request = fx.sign(fx.restart_body());
    request.body.arguments = json!({ "tampered": true });
    for _ in 0..3 {
        fx.drop_request(&request);
        fx.run();
    }
    let refusals = fx.refusals();
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].body.occurrences, 3);
    refusals[0].verify(fx.node.verifying_key()).unwrap();
}

#[test]
fn a_refused_request_does_not_move_the_ledger_head() {
    let fx = fixture();
    let before = fx.ledger().head;
    let mut request = fx.sign(fx.restart_body());
    request.body.arguments = json!({ "tampered": true });
    fx.drop_request(&request);
    fx.run();
    assert_eq!(
        fx.ledger().head,
        before,
        "junk in the inbox cannot make real requests stale"
    );
}

// ── The ledger is not reachable from handlers or resets ──────────────────

#[test]
fn the_handlers_cannot_name_the_ledger_or_the_offline_state() {
    let handlers = include_str!("../handlers.rs");
    for forbidden in [
        "Ledger",
        "ledger",
        "offline-operations",
        "super::store",
        "ReceiptDraft",
    ] {
        assert!(
            !handlers.contains(forbidden),
            "handlers.rs mentions `{forbidden}`"
        );
    }
}

#[test]
fn no_reset_core_names_the_offline_operation_directory() {
    for (name, source) in [
        (
            "execution_history_reset.rs",
            include_str!("../../../../ryeos-app/src/execution_history_reset.rs"),
        ),
        (
            "scratch.rs",
            include_str!("../../../../ryeos-app/src/execution_history_reset/scratch.rs"),
        ),
        (
            "offline_native.rs",
            include_str!("../../../../ryeos-app/src/offline_native.rs"),
        ),
    ] {
        assert!(
            !source.contains("offline-operations"),
            "{name} reaches the offline-operation directory"
        );
    }
}

// ── The local operator's path ────────────────────────────────────────────

fn restart_draft() -> LocalDraft {
    LocalDraft {
        operation: "node.allow-restart".to_owned(),
        arguments: json!({}),
        inputs: BTreeMap::new(),
        expected_result: BTreeMap::new(),
    }
}

#[test]
fn the_local_path_signs_applies_and_chains_receipts() {
    let fx = fixture();
    let first = apply_local(fx.path(), &BareHost, &fx.operator, restart_draft()).unwrap();
    let second = apply_local(fx.path(), &BareHost, &fx.operator, restart_draft()).unwrap();
    assert_eq!(first.receipt.body.sequence, 1);
    assert_eq!(second.receipt.body.sequence, 2);
    assert_eq!(
        second.receipt.body.previous,
        first.receipt.digest().unwrap()
    );
    let signer = fingerprint(&fx.operator);
    assert_eq!(second.receipt.body.request.body.signer_fingerprint, signer);
    assert!(fx.store.pending_digests().unwrap().is_empty());
}

#[test]
fn the_local_path_refuses_while_the_node_runs() {
    let fx = fixture();
    let _held = StateLock::acquire(&default_lock_path(fx.path())).unwrap();
    let error = apply_local(fx.path(), &BareHost, &fx.operator, restart_draft()).unwrap_err();
    assert!(format!("{error:#}").contains("stopped node"), "{error:#}");
}

#[test]
fn the_local_path_refuses_an_unknown_operation() {
    let fx = fixture();
    let mut draft = restart_draft();
    draft.operation = "node.nothing".to_owned();
    assert!(apply_local(fx.path(), &BareHost, &fx.operator, draft).is_err());
}

#[test]
fn the_local_path_refuses_what_the_envelope_refuses() {
    let fx = fixture();
    let mut draft = restart_draft();
    draft.arguments = json!({ "force": true });
    let error = apply_local(fx.path(), &BareHost, &fx.operator, draft).unwrap_err();
    assert!(
        format!("{error:#}").contains("invalid_arguments"),
        "{error:#}"
    );
}

#[test]
fn the_local_path_hands_a_handler_only_verified_inputs() {
    let fx = fixture();
    // A policy input for a node with no policy generation: the handler runs
    // (the input verified) and then fails on the missing generation.
    let mut draft = LocalDraft {
        operation: "node.policy-apply".to_owned(),
        arguments: json!({ "section": "external_content" }),
        inputs: BTreeMap::new(),
        expected_result: BTreeMap::new(),
    };
    draft
        .inputs
        .insert("policy".to_owned(), b"schema: 1".to_vec());
    draft
        .expected_result
        .insert("policy_generation".to_owned(), "e".repeat(64));
    let error = format!(
        "{:#}",
        apply_local(fx.path(), &BareHost, &fx.operator, draft).unwrap_err()
    );
    assert!(
        !error.contains("is not in the inbox") && !error.contains("does not hash"),
        "{error}"
    );
}

// A small helper so unused-import checks stay honest about `Value`.
#[test]
fn log_lines_name_what_was_refused() {
    let fx = fixture();
    fx.drop_bytes(b"{}");
    let report = fx.run();
    let lines = report.log_lines().join("\n");
    assert!(lines.contains("refused request"), "{lines}");
    let _: Value = json!(null);
}

// ── Nothing in the inbox or the intent records stops a startup ──────────

fn pending_for(fx: &Fixture, request: SignedRequest, phase: Phase) -> Pending {
    Pending {
        request_digest: request.digest().unwrap(),
        inbox_name: fx.drop_request(&request),
        request,
        phase,
        measured_preconditions: BTreeMap::new(),
        result: Some(json!({ "done": true })),
        discarded_grant_digests: Vec::new(),
        started_at: "2026-10-28T00:00:00Z".to_owned(),
    }
}

#[test]
fn an_inbox_too_full_to_list_whole_does_not_fail_the_startup() {
    let fx = fixture();
    for index in 0..4200 {
        std::fs::write(fx.store.inbox_dir().join(format!("junk-{index}")), b"x").unwrap();
    }
    let report = apply_pending_offline_operations(fx.path(), &BareHost).unwrap();
    assert!(report.skipped.is_none() && report.refused.is_empty());
}

#[test]
fn an_unparseable_intent_record_is_set_aside_with_a_refusal() {
    let fx = fixture();
    let digest = "a".repeat(64);
    std::fs::write(
        fx.store.pending_dir().join(format!("{digest}.json")),
        b"{ not json",
    )
    .unwrap();
    let report = fx.run();
    assert_eq!(report.refused.len(), 1);
    assert_eq!(fx.only_refusal(), RefusalReason::Malformed);
    assert!(fx.store.pending_digests().unwrap().is_empty());
}

#[test]
fn an_oversized_intent_record_is_set_aside_with_a_refusal() {
    let fx = fixture();
    let digest = "b".repeat(64);
    std::fs::write(
        fx.store.pending_dir().join(format!("{digest}.json")),
        vec![
            b' ';
            usize::try_from(crate::offline_operation::store::MAX_PENDING_BYTES).unwrap() + 1
        ],
    )
    .unwrap();
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::Malformed);
    assert!(fx.store.pending_digests().unwrap().is_empty());
}

#[test]
fn an_intent_record_for_an_operation_this_build_lacks_is_refused() {
    let fx = fixture();
    let request = fx.sign(fx.body("node.does-not-exist", json!({})));
    let pending = pending_for(&fx, request, Phase::Running);
    fx.store.save_pending(&pending).unwrap();
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::UnknownOperation);
    assert!(fx.store.pending_digests().unwrap().is_empty());
    assert!(fx.inbox_names().is_empty());
}

// ── Continuations are checked again ──────────────────────────────────────

#[test]
fn a_continuation_whose_signature_does_not_verify_is_refused() {
    let fx = fixture();
    let mut request = fx.sign(fx.restart_body());
    request.body.arguments = json!({ "tampered": true });
    let pending = pending_for(&fx, request, Phase::Running);
    fx.store.save_pending(&pending).unwrap();
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::BadSignature);
    assert!(fx.refusals()[0].body.detail.contains("may have landed"));
}

#[test]
fn a_continuation_pinned_to_neither_the_current_head_nor_its_receipts_is_refused() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.precondition
        .insert("ledger_head".into(), "9".repeat(64));
    let pending = pending_for(&fx, fx.sign(body), Phase::Running);
    fx.store.save_pending(&pending).unwrap();
    let report = fx.run();
    assert!(report.applied.is_empty());
    assert_eq!(fx.only_refusal(), RefusalReason::StaleLedgerHead);
}

#[test]
fn a_continuation_is_not_checked_against_the_clock() {
    let fx = fixture();
    let mut body = fx.restart_body();
    body.issued_at = stamp(-10800);
    body.not_after = stamp(-7200);
    let pending = pending_for(&fx, fx.sign(body), Phase::Running);
    fx.store.save_pending(&pending).unwrap();
    assert_eq!(fx.run().applied.len(), 1);
}

#[test]
fn the_local_path_finishes_an_interrupted_operation_before_its_own() {
    let fx = fixture();
    let interrupted = fx.sign(fx.restart_body());
    let digest = interrupted.digest().unwrap();
    let pending = pending_for(&fx, interrupted, Phase::Committed);
    fx.store.save_pending(&pending).unwrap();
    let applied = apply_local(fx.path(), &BareHost, &fx.operator, restart_draft()).unwrap();
    assert_eq!(applied.receipt.body.sequence, 2);
    assert!(fx.ledger().request_digests.contains(&digest));
    assert!(fx.store.pending_digests().unwrap().is_empty());
}

// ── The receipt-first crash window ───────────────────────────────────────

#[test]
fn a_node_that_died_between_the_receipt_and_the_intent_record_still_makes_the_effect() {
    let fx = fixture();
    fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let request = reset_request(&fx);
    let digest = request.digest().unwrap();
    let pending = pending_for(&fx, request.clone(), Phase::Running);
    // The receipt was appended; the record still says the handler was running.
    let ledger = Ledger::new(&fx.store, &fx.node);
    let state = ledger.load().unwrap();
    ledger
        .append(
            &state,
            ReceiptDraft {
                request,
                measured_preconditions: BTreeMap::new(),
                result: json!({ "effect": "follows this receipt" }),
                discarded_grant_digests: Vec::new(),
            },
        )
        .unwrap();
    fx.store.save_pending(&pending).unwrap();
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    assert_eq!(fx.ledger().last_sequence, 1, "no second receipt");
    assert!(fx.ledger().request_digests.contains(&digest));
    let remaining = std::fs::read_dir(authorized_keys_dir(fx.path()))
        .unwrap()
        .count();
    assert_eq!(remaining, 1, "the swap ran");
}

// ── Inputs belong to the requests that pass ──────────────────────────────

#[test]
fn an_input_with_no_request_is_cleaned_up() {
    let fx = fixture();
    let digest = fx.drop_input(b"nobody wants this");
    fx.run();
    assert!(!fx.inbox_names().contains(&format!("{digest}.input")));
}

#[test]
fn a_request_that_fails_the_envelope_cannot_delete_anothers_input() {
    let fx = fixture();
    let policy = b"schema: 1";
    let input = fx.drop_input(policy);
    // A waiting request (a head not yet reached) wants the input.
    let mut waiting = policy_apply_body(&fx, policy);
    waiting
        .precondition
        .insert("ledger_head".into(), "9".repeat(64));
    let waiting = fx.sign(waiting);
    fx.drop_request(&waiting);
    // A forged request names the same input.
    let mut forged = fx.sign(policy_apply_body(&fx, policy));
    forged.body.arguments = json!({ "section": "ingest_ignore" });
    fx.drop_request(&forged);
    let report = fx.run();
    assert_eq!(report.refused.len(), 1);
    assert!(fx.inbox_names().contains(&format!("{input}.input")));
    assert_eq!(report.waiting, 1);
}

#[test]
fn a_refused_request_leaves_an_input_another_still_names() {
    let fx = fixture();
    let policy = b"schema: 1";
    let input = fx.drop_input(policy);
    let mut waiting = policy_apply_body(&fx, policy);
    waiting
        .precondition
        .insert("ledger_head".into(), "9".repeat(64));
    fx.drop_request(&fx.sign(waiting));
    // A second, validly signed request with the same input fails its
    // preconditions: its refusal must leave the shared input in place.
    let mut stale = policy_apply_body(&fx, policy);
    stale
        .precondition
        .insert(FACT_POLICY_GENERATION.into(), "7".repeat(64));
    stale.not_after = stamp(7200);
    fx.drop_request(&fx.sign(stale));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::PreconditionFailed);
    assert!(fx.inbox_names().contains(&format!("{input}.input")));
}

// ── A failed read is not a refusal ───────────────────────────────────────

#[test]
fn an_unreadable_grant_leaves_a_signed_request_waiting_until_it_is_stuck() {
    let fx = fixture();
    let key = lillux::crypto::generate_signing_key();
    let fp = fingerprint(&key);
    let directory = authorized_keys_dir(fx.path());
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(format!("{fp}.toml")), b"not a grant").unwrap();
    let mut body = fx.restart_body();
    body.signer_fingerprint = fp;
    body.signer_grant_digest = Some("d".repeat(64));
    body.signer_origin_site_id = Some(SITE.to_owned());
    let request = SignedRequest::sign(body, &key).unwrap();
    fx.drop_request(&request);
    for startup in 1..=3 {
        let report = fx.run();
        assert!(report.refused.is_empty(), "startup {startup}");
        assert_eq!(report.waiting, 1, "startup {startup}");
        assert!(fx.refusals().is_empty());
    }
    let report = fx.run();
    assert_eq!(report.refused.len(), 1);
    assert_eq!(fx.only_refusal(), RefusalReason::Stuck);
    assert!(
        fx.refusals()[0].body.detail.contains("never began"),
        "{}",
        fx.refusals()[0].body.detail
    );
}

// ── Hosted wiring: grants, remote pins and bundle replacement ────────────

fn grant_arguments(key: &SigningKey, scopes: &[&str], class: &str, merge: bool) -> Value {
    json!({
        "public_key": base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes()),
        "scopes": scopes,
        "label": "origin node",
        "class": class,
        "origin_site_id": SITE,
        "merge_scopes": merge,
    })
}

/// The signed `authorization` policy member a grant operation reads: the
/// shipped standard lifetimes, signed by the node.
fn plant_authorization_policy(fx: &Fixture) {
    let directory = ryeos_node_runtime::node_policy::generation::policy_directory(fx.path());
    std::fs::create_dir_all(&directory).unwrap();
    let body = "schema: 3\nmax_lifetime_secs:\n  local_client: 31536000\n  remote_node: 7776000\n  \
                remote_principal: 2592000\nwarn_before_secs: 1209600\n\
                single_use_grant_max_lifetime_secs: 86400\n\
                restored_backup_warn_after_secs: 604800\n";
    std::fs::write(
        directory.join("authorization.yaml"),
        lillux::signature::sign_content(body, fx.node.signing_key(), "#", None),
    )
    .unwrap();
}

#[test]
fn the_signed_authorization_policy_states_the_single_use_lifetime() {
    use ryeos_node_runtime::node_policy::sections::authorization::NodeAuthorizationPolicy;
    let fx = fixture();
    let directory = ryeos_node_runtime::node_policy::generation::policy_directory(fx.path());
    std::fs::create_dir_all(&directory).unwrap();
    let plant = |stated: &str| {
        let body = format!(
            "schema: 3\nmax_lifetime_secs:\n  local_client: 31536000\n  remote_node: 7776000\n  \
             remote_principal: 2592000\nwarn_before_secs: 1209600\n\
             single_use_grant_max_lifetime_secs: {stated}\n\
             restored_backup_warn_after_secs: 604800\n"
        );
        std::fs::write(
            directory.join("authorization.yaml"),
            lillux::signature::sign_content(&body, fx.node.signing_key(), "#", None),
        )
        .unwrap();
    };
    plant("null");
    let stated = NodeAuthorizationPolicy::load_offline(fx.path(), &fx.node).unwrap();
    assert_eq!(stated.single_use_grant_max_lifetime_secs, None);
    plant("86400");
    let stated = NodeAuthorizationPolicy::load_offline(fx.path(), &fx.node).unwrap();
    assert_eq!(stated.single_use_grant_max_lifetime_secs, Some(86_400));
}

fn apply_grant(fx: &Fixture, arguments: Value) -> ApplyReport {
    plant_authorization_policy(fx);
    fx.drop_request(&fx.sign(fx.body("node.authorize-client", arguments)));
    fx.run()
}

fn grant_failed(report: &ApplyReport) -> bool {
    report.applied.is_empty() && matches!(report.stopped, Some(StopReason::HandlerFailed { .. }))
}

#[test]
fn authorize_client_operation_bounds_the_lifetime_and_records_who_asked() {
    let fx = fixture();
    let peer = lillux::crypto::generate_signing_key();
    let scopes = ["ryeos.execute.service.external-content/product-offer"];
    let request = fx.sign(fx.body(
        "node.authorize-client",
        grant_arguments(&peer, &scopes, "remote_principal", false),
    ));
    let digest = request.digest().unwrap();
    plant_authorization_policy(&fx);
    fx.drop_request(&request);
    let before = lillux::time::unix_secs_now();
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint(&peer),
        &authorized_keys_dir(fx.path()),
        &fx.node,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        grant.principal_class,
        ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemotePrincipal
    );
    let ryeos_node_runtime::identity::GrantExpiry::At(expires) = grant.expires_at else {
        panic!("a delegated grant must end");
    };
    assert!(expires >= before + 2_592_000 && expires <= before + 2_592_000 + 60);
    assert_eq!(
        grant.authorized_by.principal,
        format!("fp:{}", fingerprint(&fx.operator))
    );
    assert_eq!(
        grant.authorized_by.request_digest.as_deref(),
        Some(digest.as_str())
    );
}

#[test]
fn authorize_client_operation_refuses_a_lifetime_above_the_class_maximum() {
    let fx = fixture();
    let peer = lillux::crypto::generate_signing_key();
    let mut arguments = grant_arguments(
        &peer,
        &["ryeos.execute.service.objects/get"],
        "remote_principal",
        false,
    );
    arguments["lifetime_secs"] = json!(2_592_000 + 1);
    let report = apply_grant(&fx, arguments);
    assert!(grant_failed(&report), "{:?}", report.stopped);
    assert!(
        ryeos_node_runtime::identity::load_verified_authorized_key(
            &fingerprint(&peer),
            &authorized_keys_dir(fx.path()),
            &fx.node,
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn authorize_client_operation_refuses_the_operator_fingerprint() {
    let fx = fixture();
    let report = apply_grant(
        &fx,
        grant_arguments(
            &fx.operator,
            &["ryeos.execute.service.objects/get"],
            "remote_principal",
            false,
        ),
    );
    assert!(grant_failed(&report), "{:?}", report.stopped);
}

#[test]
fn authorize_client_operation_reconciles_one_grant() {
    let fx = fixture();
    let peer = lillux::crypto::generate_signing_key();
    let scopes = ["ryeos.execute.service.external-content/product-offer"];
    let report = apply_grant(&fx, grant_arguments(&peer, &scopes, "remote_node", false));
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint(&peer),
        &authorized_keys_dir(fx.path()),
        &fx.node,
    )
    .unwrap()
    .expect("the grant was written");
    assert_eq!(grant.scopes, scopes);
    assert_eq!(
        grant.principal_class,
        ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemoteNode
    );
    assert_eq!(grant.configured_origin_site_id.as_deref(), Some(SITE));
}

#[test]
fn authorize_client_operation_merges_scopes() {
    let fx = fixture();
    let peer = lillux::crypto::generate_signing_key();
    let first = "ryeos.execute.service.external-content/product-offer";
    let second = "ryeos.execute.service.objects/stage-chunk";
    apply_grant(
        &fx,
        grant_arguments(&peer, &[first], "remote_principal", false),
    );
    let report = apply_grant(
        &fx,
        grant_arguments(&peer, &[second], "remote_principal", true),
    );
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint(&peer),
        &authorized_keys_dir(fx.path()),
        &fx.node,
    )
    .unwrap()
    .unwrap();
    assert_eq!(grant.scopes, [first, second]);
    assert_eq!(fx.ledger().last_sequence, 2);
}

#[test]
fn authorize_client_operation_never_grants_offline_or_wildcard_scopes() {
    for scope in ["ryeos.offline.node.allow-restart", "ryeos.execute.*"] {
        let fx = fixture();
        let peer = lillux::crypto::generate_signing_key();
        apply_grant(&fx, grant_arguments(&peer, &[scope], "remote_node", false));
        assert_eq!(
            fx.only_refusal(),
            RefusalReason::InvalidArguments,
            "{scope}"
        );
    }
    let fx = fixture();
    let peer = lillux::crypto::generate_signing_key();
    apply_grant(
        &fx,
        grant_arguments(
            &peer,
            &["ryeos.execute.service.objects/get"],
            "local_client",
            false,
        ),
    );
    assert_eq!(fx.only_refusal(), RefusalReason::InvalidArguments);
}

#[test]
fn undelegated_operation_refused_for_remote_signer() {
    for (operation, arguments) in [
        (
            "node.authorize-client",
            grant_arguments(
                &lillux::crypto::generate_signing_key(),
                &["ryeos.execute.service.objects/get"],
                "remote_node",
                false,
            ),
        ),
        ("node.remote.pin", json!({ "name": "origin" })),
        ("node.registry.pin", registry_pin_arguments()),
        ("node.registry.unpin", json!({ "name": "pull-pub" })),
        ("node.bundle.replace", json!({ "name": "site" })),
    ] {
        let fx = fixture();
        let scope = format!("ryeos.offline.{operation}");
        let (key, grant) = fx.remote_principal(&[scope.as_str()], SITE, WildcardPolicy::Reject);
        let mut body = fx.remote_body(&key, &grant, SITE, operation);
        body.arguments = arguments;
        fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
        fx.run();
        assert_eq!(
            fx.only_refusal(),
            RefusalReason::NotDelegable,
            "{operation}"
        );
    }
}

/// A host that records what the remote-pin and bundle-replace handlers hand
/// it, standing for the daemon's.
#[derive(Default)]
struct RecordingHost {
    pinned: std::cell::RefCell<Vec<(String, Vec<u8>)>>,
    replaced: std::cell::RefCell<Vec<(String, Vec<u8>, bool)>>,
}

impl OfflineHost for RecordingHost {
    fn image_seed(&self) -> Option<crate::offline_operation::host::ImageSeed> {
        None
    }

    fn applies_daemon_start_only(&self) -> bool {
        true
    }

    fn scheduler_history_participant(
        &self,
        _app_root: &Path,
    ) -> anyhow::Result<
        Option<Box<dyn ryeos_app::execution_history_reset::SchedulerHistoryResetParticipant>>,
    > {
        Ok(None)
    }

    fn pin_remote(
        &self,
        request: crate::offline_operation::host::RemotePin<'_>,
    ) -> anyhow::Result<Value> {
        request
            .state_lock
            .ensure_protects_app_root(request.app_root)?;
        self.pinned
            .borrow_mut()
            .push((request.name.to_owned(), request.descriptor.to_vec()));
        Ok(json!({ "pinned": request.name }))
    }

    fn replace_bundle(
        &self,
        request: crate::offline_operation::host::BundleReplace<'_>,
    ) -> anyhow::Result<Value> {
        request
            .state_lock
            .ensure_protects_app_root(request.app_root)?;
        self.replaced.borrow_mut().push((
            request.name.to_owned(),
            request.archive.to_vec(),
            request.preserve_runtime_artifacts,
        ));
        Ok(json!({ "replaced": request.name }))
    }
}

#[test]
fn remote_pin_and_bundle_replace_hand_their_verified_input_to_the_host() {
    let fx = fixture();
    let host = RecordingHost::default();
    let descriptor = b"version: 1\n".to_vec();
    let mut pin = fx.body("node.remote.pin", json!({ "name": "origin" }));
    pin.inputs
        .insert("descriptor".to_owned(), fx.drop_input(&descriptor));
    fx.drop_request(&fx.sign(pin));
    let report = apply_pending_offline_operations(fx.path(), &host).unwrap();
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    assert_eq!(
        *host.pinned.borrow(),
        [("origin".to_owned(), descriptor.clone())]
    );

    let archive = b"not inspected by the table".to_vec();
    let mut replace = fx.body(
        "node.bundle.replace",
        json!({ "name": "site", "preserve_runtime_artifacts": true }),
    );
    replace
        .inputs
        .insert("archive".to_owned(), fx.drop_input(&archive));
    fx.drop_request(&fx.sign(replace));
    let report = apply_pending_offline_operations(fx.path(), &host).unwrap();
    assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
    assert_eq!(
        *host.replaced.borrow(),
        [("site".to_owned(), archive, true)]
    );
}

#[test]
fn a_host_without_the_cores_refuses_remote_pin_and_bundle_replace() {
    let fx = fixture();
    let mut pin = fx.body("node.remote.pin", json!({ "name": "origin" }));
    pin.inputs
        .insert("descriptor".to_owned(), fx.drop_input(b"version: 1\n"));
    fx.drop_request(&fx.sign(pin));
    let report = fx.run();
    assert!(report.applied.is_empty());
    assert!(fx.ledger().last_sequence == 0);
}

// ── The authorization revocation ─────────────────────────────────────────

fn revoke_request(fx: &Fixture, fingerprint: &str, reason: &str) -> SignedRequest {
    fx.sign(fx.body(
        "node.authorization.revoke",
        json!({ "fingerprint": fingerprint, "reason": reason }),
    ))
}

#[test]
fn revoke_converges_on_rerun() {
    let fx = fixture();
    let (key, digest) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let target = fingerprint(&key);
    let directory = authorized_keys_dir(fx.path());

    let first = revoke_request(&fx, &target, "key compromised");
    let first_digest = first.digest().unwrap();
    fx.drop_request(&first);
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    let receipt = Ledger::new(&fx.store, &fx.node)
        .find_receipt(&fx.ledger(), &first_digest)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.body.discarded_grant_digests, vec![digest.clone()]);
    assert!(!directory.join(format!("{target}.toml")).exists());
    let tombstone = ryeos_node_runtime::grant_revocation::read_tombstone(
        &ryeos_node_runtime::grant_revocation::revocations_dir(&directory),
        &digest,
        &fx.node,
    )
    .unwrap()
    .expect("the revocation left a tombstone");
    assert_eq!(tombstone.fingerprint, target);
    assert_eq!(tombstone.reason, "key compromised");

    // A second request for the same, now revoked, fingerprint applies and
    // changes nothing: the first tombstone stands.
    let second = revoke_request(&fx, &target, "asked again");
    fx.drop_request(&second);
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    let tombstone = ryeos_node_runtime::grant_revocation::read_tombstone(
        &ryeos_node_runtime::grant_revocation::revocations_dir(&directory),
        &digest,
        &fx.node,
    )
    .unwrap()
    .unwrap();
    assert_eq!(tombstone.reason, "key compromised");
}

#[test]
fn revoke_refuses_unknown_fingerprint_typed() {
    let fx = fixture();
    let unknown = "f".repeat(64);
    fx.drop_request(&revoke_request(&fx, &unknown, "never granted"));
    let report = fx.run();
    assert!(report.applied.is_empty(), "{:?}", report.stopped);
    let Some(StopReason::HandlerFailed { .. }) = &report.stopped else {
        panic!("expected a handler refusal, got {:?}", report.stopped);
    };
    assert!(
        format!("{:?}", report.stopped).contains("grant_not_found"),
        "{:?}",
        report.stopped
    );
}

// ── Delegated key linking: grants, uses and nodes ────────────────────────

const LINK_SCOPE: &str = "ryeos.offline.node.key.link";

fn check_at(fx: &Fixture, request: &SignedRequest) -> Result<(), Refusal> {
    Envelope {
        app_root: fx.path(),
        node: &fx.node,
        now: lillux::time::unix_secs_now(),
        enforce_clock: false,
    }
    .check(request)
}

#[test]
fn a_one_use_grant_is_spent_by_one_request_and_a_resumed_request_spends_nothing() {
    let fx = fixture();
    let grant = lillux::sha256_hex(b"grant");
    let first = lillux::sha256_hex(b"first");
    let second = lillux::sha256_hex(b"second");
    let spend = |request: &str| {
        spend_grant_use(fx.path(), &fx.node, &grant, request, LINK_SCOPE, 1).unwrap()
    };
    assert!(matches!(spend(&first), Ok(Claim::Claimed)));
    // The request recovered after stopping half-way finds its own record.
    assert!(matches!(spend(&first), Ok(Claim::Resumed)));
    let refused = spend(&second).unwrap_err();
    assert_eq!(refused.reason, RefusalReason::GrantUsesExhausted);
    assert_eq!(refused.reason.code(), "grant_uses_exhausted");
    // The refused request left no record, and the first still resumes.
    assert!(matches!(spend(&first), Ok(Claim::Resumed)));
}

#[test]
fn a_grant_made_for_one_node_is_refused_by_another() {
    let node_a = fixture();
    let node_b = fixture();
    let (key, digest) = node_a.remote_principal(&[LINK_SCOPE], SITE, WildcardPolicy::Reject);
    // Node B is handed node A's grant file and a request signed under it.
    let directory = authorized_keys_dir(node_b.path());
    std::fs::create_dir_all(&directory).unwrap();
    let name = format!("{}.toml", fingerprint(&key));
    std::fs::copy(
        authorized_keys_dir(node_a.path()).join(&name),
        directory.join(&name),
    )
    .unwrap();
    let body = node_b.remote_body(&key, &digest, SITE, "node.key.link");
    let request = SignedRequest::sign(body, &key).unwrap();
    // The grant is signed by node A, so node B cannot verify it.
    let refusal = check_at(&node_b, &request).unwrap_err();
    assert_eq!(refusal.reason, RefusalReason::UnknownSigner);
    // The same request is refused by node A as being for another node.
    let refusal = check_at(&node_a, &request).unwrap_err();
    assert_eq!(refusal.reason, RefusalReason::WrongNode);
}

#[test]
fn a_constrained_link_grant_not_issued_by_the_operators_side_is_refused() {
    let fx = fixture();
    let key = lillux::crypto::generate_signing_key();
    let stranger = lillux::crypto::generate_signing_key();
    // The grant is well formed and bound to the key's own fingerprint, but
    // it was asked for by a key that does not speak for the operator's owner.
    let digest = fx.write_constrained_link_grant(&key, &fingerprint(&stranger));
    let mut body = fx.remote_body(&key, &digest, SITE, "node.key.link");
    body.arguments = json!({ "link": { "body": { "key": format!("fp:{}", fingerprint(&key)) } } });
    let refusal = check_at(&fx, &SignedRequest::sign(body, &key).unwrap()).unwrap_err();
    assert_eq!(refusal.reason, RefusalReason::KeyLinkGrantNotOperatorIssued);
}

#[test]
fn no_grant_path_links_a_key_without_the_operators_own_signature_or_a_constraint() {
    let fx = fixture();
    // A key with no grant at all, signing as itself.
    let stranger = lillux::crypto::generate_signing_key();
    let mut body = fx.body("node.key.link", json!({}));
    body.signer_fingerprint = fingerprint(&stranger);
    let refusal = check_at(&fx, &SignedRequest::sign(body, &stranger).unwrap()).unwrap_err();
    assert_eq!(refusal.reason, RefusalReason::UnknownSigner);
    // A remote principal whose grant names the scope, carries no constraint
    // and was not asked for by the operator's side. The operator check runs
    // before the constraint check, so this is the refusal; the missing
    // constraint on its own is covered in the envelope tests.
    let (key, digest) = fx.remote_principal(&[LINK_SCOPE], SITE, WildcardPolicy::Reject);
    let body = fx.remote_body(&key, &digest, SITE, "node.key.link");
    let refusal = check_at(&fx, &SignedRequest::sign(body, &key).unwrap()).unwrap_err();
    assert_eq!(refusal.reason, RefusalReason::KeyLinkGrantNotOperatorIssued);
}

// ── Pinned principal records ─────────────────────────────────────────────

mod principal_pins {
    use ryeos_engine::trust::{
        OwnerVia, PrincipalEventKind, PrincipalRecord, TrustStore, load_node_verifying_key,
        load_principal_pins, principal_pins_dir, principal_record_for_tests,
    };

    use super::*;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    /// A record rooted at `key(1)` that adds each of `added`, in order.
    fn record_adding(added: &[u8]) -> PrincipalRecord {
        let root = key(1);
        let keys: Vec<SigningKey> = added.iter().map(|byte| key(*byte)).collect();
        let events: Vec<(PrincipalEventKind, &SigningKey, &SigningKey)> = keys
            .iter()
            .map(|subject| (PrincipalEventKind::AddKey, &root, subject))
            .collect();
        principal_record_for_tests(&root, &events)
    }

    fn head_of(record: &PrincipalRecord) -> String {
        record.verify().unwrap().head_digest().to_owned()
    }

    fn pin_request(fx: &Fixture, record: &PrincipalRecord, expected: &str) -> SignedRequest {
        let bytes = serde_json::to_vec(record).unwrap();
        let mut body = fx.body(
            "node.principal.pin",
            json!({ "expected_head_digest": expected }),
        );
        body.inputs
            .insert("record".into(), lillux::sha256_hex(&bytes));
        fx.drop_input(&bytes);
        fx.sign(body)
    }

    /// Pin `record` and run the apply.
    fn pin(fx: &Fixture, record: &PrincipalRecord) -> (SignedRequest, ApplyReport) {
        pin_expecting(fx, record, &head_of(record))
    }

    fn pin_expecting(
        fx: &Fixture,
        record: &PrincipalRecord,
        expected: &str,
    ) -> (SignedRequest, ApplyReport) {
        let request = pin_request(fx, record, expected);
        fx.drop_request(&request);
        let report = fx.run();
        (request, report)
    }

    fn receipt_result(fx: &Fixture, request: &SignedRequest) -> Value {
        Ledger::new(&fx.store, &fx.node)
            .find_receipt(&fx.ledger(), &request.digest().unwrap())
            .unwrap()
            .expect("the request has a receipt")
            .body
            .result
    }

    fn pins_on_disk(fx: &Fixture) -> Vec<ryeos_engine::trust::PrincipalPinEntry> {
        let node_key = load_node_verifying_key(fx.path()).unwrap();
        load_principal_pins(fx.path(), &node_key).unwrap()
    }

    #[test]
    fn principal_pin_applies_and_owner_resolves() {
        let fx = fixture();
        let record = record_adding(&[2]);
        let (request, report) = pin(&fx, &record);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["principal"], record.principal);
        assert_eq!(result["head_seq"], 1);
        assert_eq!(result["head_digest"], head_of(&record));
        assert_eq!(result["added_events"][0]["kind"], "add_key");
        assert_eq!(result["keys"].as_array().unwrap().len(), 2);

        let registry = TrustStore::load_node_registry(fx.path()).unwrap();
        let owner = registry.owner_for(&fingerprint(&key(2))).unwrap();
        assert_eq!(owner.principal.to_string(), record.principal);
        assert!(
            matches!(owner.via, OwnerVia::Record { .. }),
            "{:?}",
            owner.via
        );
    }

    #[test]
    fn principal_pin_refuses_a_head_mismatch() {
        let fx = fixture();
        let record = record_adding(&[2]);
        let (_, report) = pin_expecting(&fx, &record, &format!("sha256:{}", "a".repeat(64)));
        assert!(report.applied.is_empty());
        let stopped = format!("{:?}", report.stopped);
        assert!(stopped.contains("principal_pin_head_mismatch"), "{stopped}");
        // The refusal never offers the record's own head as the one to expect.
        let head = record.verify().unwrap().head_digest().to_owned();
        assert!(!stopped.contains(&head), "{stopped}");
        assert!(
            !principal_pins_dir(fx.path()).exists(),
            "nothing is written"
        );
    }

    #[test]
    fn principal_pin_takes_the_tagged_head_only() {
        let fx = fixture();
        let record = record_adding(&[2]);
        let tagged = head_of(&record);
        let bare = tagged.strip_prefix("sha256:").unwrap().to_owned();
        let (_, report) = pin_expecting(&fx, &record, &bare);
        assert!(report.applied.is_empty());
        // A malformed argument is refused before the handler runs: the
        // request is refused (typed InvalidArguments), not a stop of the
        // queue, and the argument check names the tagged form.
        assert_eq!(fx.only_refusal(), RefusalReason::InvalidArguments);
        let message = crate::offline_operation::handlers::PrincipalPinArguments {
            expected_head_digest: bare.clone(),
        }
        .validate()
        .unwrap_err()
        .to_string();
        assert!(message.contains("principal_head_untagged"), "{message}");
        assert!(message.contains("sha256:<hex>"), "{message}");
        assert!(
            !principal_pins_dir(fx.path()).exists(),
            "nothing is written"
        );
        // The same head, tagged, pins (on a node that has not seen the
        // refused request).
        let fresh = fixture();
        let (_, report) = pin_expecting(&fresh, &record, &tagged);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    }

    #[test]
    fn principal_repin_that_forks_is_refused_and_keeps_the_old_pin() {
        let fx = fixture();
        let first = record_adding(&[2]);
        assert_eq!(pin(&fx, &first).1.applied.len(), 1);
        let forked = record_adding(&[3]);
        let (_, report) = pin(&fx, &forked);
        assert!(report.applied.is_empty());
        assert!(
            format!("{:?}", report.stopped).contains("principal_record_fork"),
            "{:?}",
            report.stopped
        );
        let pins = pins_on_disk(&fx);
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].record.head_digest(), head_of(&first));
    }

    #[test]
    fn principal_pin_reports_revokes_first() {
        let fx = fixture();
        let first = record_adding(&[2, 3]);
        assert_eq!(pin(&fx, &first).1.applied.len(), 1);

        let root = key(1);
        let (k2, k3, k4) = (key(2), key(3), key(4));
        let extended = principal_record_for_tests(
            &root,
            &[
                (PrincipalEventKind::AddKey, &root, &k2),
                (PrincipalEventKind::AddKey, &root, &k3),
                (PrincipalEventKind::AddKey, &root, &k4),
                (PrincipalEventKind::RevokeKey, &root, &k2),
            ],
        );
        let (request, report) = pin(&fx, &extended);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        let result = receipt_result(&fx, &request);
        let added = result["added_events"].as_array().unwrap();
        assert_eq!(added.len(), 2);
        assert_eq!(added[0]["kind"], "revoke_key");
        assert_eq!(added[0]["seq"], 4);
        assert_eq!(added[0]["subject"], format!("fp:{}", fingerprint(&k2)));
        assert_eq!(added[1]["kind"], "add_key");
        assert_eq!(added[1]["seq"], 3);
        let state_of = |key: &SigningKey| {
            let fp = format!("fp:{}", fingerprint(key));
            result["keys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["fp"] == fp)
                .map(|entry| entry["state"].clone())
        };
        assert_eq!(state_of(&k2), Some(json!("revoked")));
        assert_eq!(state_of(&k4), Some(json!("active")));
    }

    fn pinned_stop_receipt(stop: PrincipalEventKind) -> (Fixture, Value, String) {
        let fx = fixture();
        let (root, k2) = (key(1), key(2));
        let grant = fx.write_grant(&k2, &[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
        let first = record_adding(&[2]);
        assert_eq!(pin(&fx, &first).1.applied.len(), 1);
        assert!(
            !tombstoned(&fx, &grant),
            "an active key keeps its grant when pinned"
        );
        let extended = principal_record_for_tests(
            &root,
            &[(PrincipalEventKind::AddKey, &root, &k2), (stop, &root, &k2)],
        );
        let (request, report) = pin(&fx, &extended);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        let result = receipt_result(&fx, &request);
        (fx, result, grant)
    }

    #[test]
    fn pinning_a_revoke_ends_the_keys_grants() {
        let (fx, result, grant) = pinned_stop_receipt(PrincipalEventKind::RevokeKey);
        assert!(tombstoned(&fx, &grant), "the revoked key's grant is ended");
        assert!(grant_state(&fx, &fingerprint(&key(2))).is_none());
        let ended = result["grants_revoked"].as_array().unwrap();
        assert_eq!(ended.len(), 1, "{result}");
        assert_eq!(ended[0]["grant_digest"], grant);
        assert_eq!(ended[0]["fingerprint"], fingerprint(&key(2)));
    }

    #[test]
    fn pinning_a_retire_ends_the_keys_grants() {
        let (fx, result, grant) = pinned_stop_receipt(PrincipalEventKind::RetireKey);
        assert!(tombstoned(&fx, &grant), "the retired key's grant is ended");
        let ended = result["grants_revoked"].as_array().unwrap();
        assert_eq!(ended.len(), 1, "{result}");
        assert_eq!(ended[0]["grant_digest"], grant);
    }

    #[test]
    fn principal_pin_survives_restart() {
        let fx = fixture();
        let record = record_adding(&[2]);
        assert_eq!(pin(&fx, &record).1.applied.len(), 1);
        // A new process holds nothing in memory: it reads the volume.
        let pins = pins_on_disk(&fx);
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].principal.to_string(), record.principal);
        assert_eq!(pins[0].record.head_digest(), head_of(&record));
        let registry = TrustStore::load_node_registry(fx.path()).unwrap();
        let owner = registry.owner_for(&fingerprint(&key(2))).unwrap();
        assert_eq!(owner.principal.to_string(), record.principal);
    }

    #[test]
    fn principal_unpin_tombstone_survives_put_back() {
        let fx = fixture();
        let record = record_adding(&[2]);
        assert_eq!(pin(&fx, &record).1.applied.len(), 1);
        let hex = record.principal.strip_prefix("pid:v1:").unwrap().to_owned();
        let pin_file = principal_pins_dir(fx.path()).join(format!("{hex}.pin.json"));
        let saved = std::fs::read(&pin_file).unwrap();

        let body = fx.body(
            "node.principal.unpin",
            json!({ "principal": record.principal, "reason": "withdrawn in a test" }),
        );
        let request = fx.sign(body);
        fx.drop_request(&request);
        assert_eq!(fx.run().applied.len(), 1);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["principal"], record.principal);
        assert!(pins_on_disk(&fx).is_empty());

        // The withdrawn pin file is put back byte for byte: it stays dead.
        std::fs::write(&pin_file, &saved).unwrap();
        assert!(pins_on_disk(&fx).is_empty());
        let registry = TrustStore::load_node_registry(fx.path()).unwrap();
        // The key no longer speaks for the withdrawn principal; with no pin or
        // link it is its own solo principal again.
        let owner = registry.owner_for(&fingerprint(&key(2))).unwrap();
        assert_ne!(owner.principal.to_string(), record.principal);
        assert_eq!(owner.via, ryeos_engine::trust::OwnerVia::Solo);
    }

    #[test]
    fn principal_pin_is_local_signer_only() {
        let fx = fixture();
        let record = record_adding(&[2]);
        let scope = "ryeos.offline.node.principal.pin";
        let (remote, grant) = fx.remote_principal(&[scope], SITE, WildcardPolicy::Reject);
        let bytes = serde_json::to_vec(&record).unwrap();
        let mut body = fx.remote_body(&remote, &grant, SITE, "node.principal.pin");
        body.arguments = json!({ "expected_head_digest": head_of(&record) });
        body.inputs
            .insert("record".into(), lillux::sha256_hex(&bytes));
        fx.drop_input(&bytes);
        fx.drop_request(&SignedRequest::sign(body, &remote).unwrap());
        fx.run();
        assert_eq!(fx.only_refusal(), RefusalReason::LocalSignerOnly);
        assert!(!principal_pins_dir(fx.path()).exists());
    }
}

// ── Applying a staged bundle ─────────────────────────────────────────────

mod apply_staged {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};
    use crate::bundle_staging::{
        DeclaredFacets, SOURCE_REMOTE, STAGING_SCHEMA, StagedSource, StagingArea, StagingCaps,
        StagingRecord, TreeFile, tree_digest,
    };
    use crate::offline_operation::bundle_apply::{
        bundle_set_after, bundle_set_after_plan, installed_bundle_names,
    };
    use crate::offline_operation::host::{StageReplace, StagedBundleApply};

    const OPERATION: &str = "node.bundle.apply-staged";
    const PLAN_OPERATION: &str = "node.bundle.apply-staged-plan";
    /// The publication record hash the plan tests give their stages.
    const RECORD_HASH: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    /// What the fake host does when asked to apply a stage.
    enum Behaviour {
        /// Register the bundle as the install would and report success.
        Install,
        /// Refuse with a closed code.
        Refuse(ApplyRefusalCode),
        /// Install every bundle but the one of this name, which is refused
        /// with the code.
        RefuseName(String, ApplyRefusalCode),
        /// A fault of the environment.
        Fault,
        /// Install every bundle but the one of this name, whose install fails
        /// with a fault of the environment.
        FaultName(String),
    }

    struct StagingHost {
        behaviour: Behaviour,
        calls: Cell<usize>,
        seen: RefCell<Vec<(String, String, bool)>>,
        /// What each call was asked to do about an installed bundle.
        modes: RefCell<Vec<StageReplace>>,
    }

    impl StagingHost {
        fn new(behaviour: Behaviour) -> Self {
            Self {
                behaviour,
                calls: Cell::new(0),
                seen: RefCell::new(Vec::new()),
                modes: RefCell::new(Vec::new()),
            }
        }
    }

    impl OfflineHost for StagingHost {
        fn image_seed(&self) -> Option<crate::offline_operation::host::ImageSeed> {
            None
        }

        fn applies_daemon_start_only(&self) -> bool {
            true
        }

        fn scheduler_history_participant(
            &self,
            _app_root: &Path,
        ) -> anyhow::Result<
            Option<Box<dyn ryeos_app::execution_history_reset::SchedulerHistoryResetParticipant>>,
        > {
            Ok(None)
        }

        fn apply_staged_bundle(&self, request: StagedBundleApply<'_>) -> anyhow::Result<Value> {
            request
                .state_lock
                .ensure_protects_app_root(request.app_root)?;
            self.calls.set(self.calls.get() + 1);
            self.seen.borrow_mut().push((
                request.staged.record.bundle_name.clone(),
                request.staged.record.tree_digest.clone(),
                request.replace.replaces(),
            ));
            self.modes.borrow_mut().push(request.replace);
            let install = || -> anyhow::Result<Value> {
                let registrations = request.app_root.join(".ryeos/node/bundles");
                std::fs::create_dir_all(&registrations)?;
                std::fs::write(
                    registrations.join(format!("{}.yaml", request.staged.record.bundle_name)),
                    b"kind: node\n",
                )?;
                Ok(
                    json!({ "name": request.staged.record.bundle_name, "replaced": request.replace.replaces() }),
                )
            };
            match &self.behaviour {
                Behaviour::Install => install(),
                Behaviour::RefuseName(name, _) if *name != request.staged.record.bundle_name => {
                    install()
                }
                Behaviour::Refuse(code) | Behaviour::RefuseName(_, code) => Err(
                    anyhow::Error::new(ApplyRefusal::new(*code, "refused by the host"))
                        .context("install"),
                ),
                Behaviour::FaultName(name) if *name != request.staged.record.bundle_name => {
                    install()
                }
                Behaviour::Fault | Behaviour::FaultName(_) => {
                    Err(anyhow::anyhow!("the disk is full"))
                }
            }
        }
    }

    fn area(fx: &Fixture) -> StagingArea {
        StagingArea::open(fx.path()).unwrap()
    }

    /// Commit a stage of `name` requested by an arbitrary key, and return its
    /// digest.
    fn stage(fx: &Fixture, name: &str, content: &[u8]) -> String {
        stage_with_record_hash(fx, name, content, None)
    }

    /// Like [`stage`], with the publication record hash the stage was pulled
    /// from.
    fn stage_with_record_hash(
        fx: &Fixture,
        name: &str,
        content: &[u8],
        record_hash: Option<&str>,
    ) -> String {
        let digest = tree_digest(
            name,
            &[TreeFile {
                path: "f.txt".to_owned(),
                hash: lillux::sha256_hex(content),
                size: content.len() as u64,
                mode: 0o644,
            }],
        )
        .unwrap();
        let record = StagingRecord {
            schema: STAGING_SCHEMA.to_owned(),
            bundle_name: name.to_owned(),
            tree_digest: digest.clone(),
            source: StagedSource {
                kind: SOURCE_REMOTE.to_owned(),
                origin: "remote:test".to_owned(),
                publication_record_hash: record_hash.map(str::to_owned),
                pinned_node: None,
                manifest_hash: None,
                index_sequence: None,
            },
            // Not the operator: nothing the record says about who asked may
            // matter to the decision.
            requested_by: "e".repeat(64),
            policy_generation: "4".repeat(64),
            declared: DeclaredFacets {
                provides_kinds: vec!["anything".to_owned()],
                requires_kinds: Vec::new(),
                uses_kinds: Vec::new(),
            },
            file_count: 1,
            total_bytes: content.len() as u64,
            evidence: BTreeMap::new(),
            staged_at: "2026-11-27T00:00:00Z".to_owned(),
        };
        let area = area(fx);
        let temp = area.begin().unwrap();
        std::fs::write(temp.tree().join("f.txt"), content).unwrap();
        area.commit(
            temp,
            record,
            &[("note.json".to_owned(), b"{}".to_vec())],
            &StagingCaps::TEST_GENEROUS,
            fx.node.signing_key(),
        )
        .unwrap();
        digest
    }

    fn apply_body(fx: &Fixture, name: &str, digest: &str, expected: Option<String>) -> RequestBody {
        let expected = expected.unwrap_or_else(|| {
            bundle_set_after(&installed_bundle_names(fx.path()).unwrap(), name, digest).unwrap()
        });
        fx.body(
            OPERATION,
            json!({
                "mode": "next_start",
                "name": name,
                "staged_digest": digest,
                "expected_bundle_set": expected,
            }),
        )
    }

    fn run_with(fx: &Fixture, host: &StagingHost) -> ApplyReport {
        apply_pending_offline_operations(fx.path(), host).unwrap()
    }

    fn receipt_result(fx: &Fixture, request: &SignedRequest) -> Value {
        Ledger::new(&fx.store, &fx.node)
            .find_receipt(&fx.ledger(), &request.digest().unwrap())
            .unwrap()
            .expect("the request has a receipt")
            .body
            .result
    }

    #[test]
    fn a_good_stage_is_applied_receipted_and_removed_whoever_asked_for_it() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(
            *host.seen.borrow(),
            [("site".to_owned(), digest.clone(), false)]
        );
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "applied");
        assert_eq!(result["staged_digest"], digest);
        assert_eq!(result["stage_policy_generation"], "4".repeat(64));
        assert_eq!(result["current_policy_generation"], "absent");
        assert_eq!(result["stage_removed"], true);
        assert_eq!(result["converged"], false);
        assert!(result["note"].as_str().unwrap().contains("not_after"));
        // The stage is gone and the registration set changed.
        assert!(
            area(&fx)
                .list(&fx.node.signing_key().verifying_key())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            installed_bundle_names(fx.path())
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            ["site".to_owned()]
        );
        // The request is consumed.
        assert!(fx.inbox_names().is_empty());
    }

    #[test]
    fn a_wrong_expected_bundle_set_is_refused_before_the_host_is_asked() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let request = fx.sign(apply_body(&fx, "site", &digest, Some("0".repeat(64))));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        // A refusal is a receipt in the ledger and consumes the request.
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(host.calls.get(), 0);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "refused");
        assert_eq!(result["code"], "bundle_set_mismatch");
        assert_eq!(result["marker_written"], true);
        assert!(fx.inbox_names().is_empty());
        assert!(installed_bundle_names(fx.path()).unwrap().is_empty());
        // The stage stays, and now shows its refusal to an operator.
        let listed = area(&fx)
            .list(&fx.node.signing_key().verifying_key())
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0].refusal.as_ref().map(|marker| marker.code),
            Some(ApplyRefusalCode::BundleSetMismatch)
        );
        assert_eq!(
            listed[0]
                .refusal
                .as_ref()
                .map(|marker| marker.request_digest.clone()),
            Some(request.digest().unwrap())
        );
        // Replaying the same request is refused by the ledger, not retried.
        fx.drop_request(&request);
        let again = run_with(&fx, &host);
        assert!(again.applied.is_empty());
        assert_eq!(host.calls.get(), 0);
    }

    #[test]
    fn the_status_report_shows_the_refused_outcome_and_its_code() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        fx.drop_request(&fx.sign(apply_body(&fx, "site", &digest, Some("0".repeat(64)))));
        run_with(&fx, &StagingHost::new(Behaviour::Install));
        let status = crate::offline_operation::deliver::status_report(fx.path(), &fx.node).unwrap();
        let receipts = status["receipts"].as_array().unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0]["operation"], OPERATION);
        assert_eq!(receipts[0]["outcome"], "refused");
        assert_eq!(receipts[0]["code"], "bundle_set_mismatch");
    }

    #[test]
    fn a_missing_stage_or_area_is_refused_with_no_marker() {
        let fx = fixture();
        let digest = "d".repeat(64);
        // No staging area at all.
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        assert_eq!(run_with(&fx, &host).applied.len(), 1);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["code"], "stage_not_found");
        assert_eq!(result["marker_written"], false);
        // An area with other stages but not this one.
        stage(&fx, "other", b"x");
        let second = fx.sign(apply_body(&fx, "site", &digest, None));
        fx.drop_request(&second);
        assert_eq!(run_with(&fx, &host).applied.len(), 1);
        let result = receipt_result(&fx, &second);
        assert_eq!(result["code"], "stage_not_found");
        assert_eq!(result["marker_written"], false);
        assert_eq!(host.calls.get(), 0);
    }

    #[test]
    fn a_stage_whose_record_does_not_verify_is_refused_and_gets_no_marker() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let record = area(&fx).root().join(&digest).join("stage.record");
        let mut bytes = std::fs::read(&record).unwrap();
        let at = bytes.iter().position(|b| *b == b'"').unwrap();
        bytes[at + 1] = b'X';
        std::fs::write(&record, bytes).unwrap();
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        assert_eq!(run_with(&fx, &host).applied.len(), 1);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["code"], "stage_record_unverified");
        assert_eq!(result["marker_written"], false);
        assert!(
            !area(&fx)
                .root()
                .join(&digest)
                .join("apply.refused")
                .exists()
        );
        assert_eq!(host.calls.get(), 0);
    }

    #[test]
    fn an_edited_evidence_file_is_refused() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        std::fs::write(area(&fx).root().join(&digest).join("note.json"), b"{ }").unwrap();
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        run_with(&fx, &host);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["code"], "stage_evidence_mismatch");
        // The record verified, so the node testifies to the refusal.
        assert_eq!(result["marker_written"], true);
        assert_eq!(host.calls.get(), 0);
    }

    #[test]
    fn a_name_that_is_not_the_stages_is_refused() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let request = fx.sign(apply_body(&fx, "other", &digest, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        run_with(&fx, &host);
        assert_eq!(receipt_result(&fx, &request)["code"], "stage_name_mismatch");
        assert_eq!(host.calls.get(), 0);
    }

    #[test]
    fn a_refusal_from_the_install_is_a_refused_receipt_with_its_code() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Refuse(ApplyRefusalCode::AdmissionRefused));
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "refused");
        assert_eq!(result["code"], "admission_refused");
        assert!(installed_bundle_names(fx.path()).unwrap().is_empty());
        assert_eq!(
            area(&fx)
                .list(&fx.node.signing_key().verifying_key())
                .unwrap()[0]
                .refusal
                .as_ref()
                .map(|marker| marker.code),
            Some(ApplyRefusalCode::AdmissionRefused)
        );
    }

    #[test]
    fn a_fault_of_the_environment_is_a_retry_not_a_refusal() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Fault);
        let report = run_with(&fx, &host);
        assert!(report.applied.is_empty());
        assert!(matches!(
            report.stopped,
            Some(StopReason::HandlerFailed { .. })
        ));
        assert_eq!(fx.ledger().last_sequence, 0);
        // No marker, and the stage is untouched.
        assert!(
            !area(&fx)
                .root()
                .join(&digest)
                .join("apply.refused")
                .exists()
        );
        assert!(area(&fx).root().join(&digest).join("stage.record").exists());
    }

    #[test]
    fn a_rerun_after_the_marker_returns_the_same_refusal_without_the_host() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        // The node died after writing the marker and before the receipt.
        area(&fx)
            .write_refusal_marker(
                &digest,
                &request.digest().unwrap(),
                ApplyRefusalCode::TreeDigestMismatch,
                &fingerprint(&fx.operator),
                fx.node.signing_key(),
            )
            .unwrap();
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        assert_eq!(run_with(&fx, &host).applied.len(), 1);
        assert_eq!(host.calls.get(), 0);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "refused");
        assert_eq!(result["code"], "tree_digest_mismatch");
    }

    #[test]
    fn a_marker_for_another_request_does_not_stop_a_new_one() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        area(&fx)
            .write_refusal_marker(
                &digest,
                &"9".repeat(64),
                ApplyRefusalCode::TreeInvalid,
                &fingerprint(&fx.operator),
                fx.node.signing_key(),
            )
            .unwrap();
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        assert_eq!(run_with(&fx, &host).applied.len(), 1);
        assert_eq!(host.calls.get(), 1);
        assert_eq!(receipt_result(&fx, &request)["outcome"], "applied");
    }

    #[test]
    fn the_replace_flag_reaches_the_host() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let mut body = apply_body(&fx, "site", &digest, None);
        body.arguments["replace"] = json!(true);
        fx.drop_request(&fx.sign(body));
        let host = StagingHost::new(Behaviour::Install);
        run_with(&fx, &host);
        assert_eq!(*host.seen.borrow(), [("site".to_owned(), digest, true)]);
    }

    #[test]
    fn only_the_local_operator_may_sign_it_even_with_the_exact_scope() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let scope = format!("ryeos.offline.{OPERATION}");
        let (key, grant) = fx.remote_principal(&[scope.as_str()], SITE, WildcardPolicy::Reject);
        let mut body = fx.remote_body(&key, &grant, SITE, OPERATION);
        body.arguments = json!({
            "mode": "next_start",
            "name": "site",
            "staged_digest": digest,
            "expected_bundle_set": bundle_set_after(
                &installed_bundle_names(fx.path()).unwrap(), "site", &digest
            ).unwrap(),
        });
        fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
        let host = StagingHost::new(Behaviour::Install);
        run_with(&fx, &host);
        assert_eq!(fx.only_refusal(), RefusalReason::LocalSignerOnly);
        assert_eq!(host.calls.get(), 0);
    }

    #[test]
    fn a_grant_without_the_scope_is_refused() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let (key, grant) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
        let mut body = fx.remote_body(&key, &grant, SITE, OPERATION);
        body.arguments = json!({
            "mode": "next_start",
            "name": "site",
            "staged_digest": digest,
            "expected_bundle_set": "0".repeat(64),
        });
        fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
        run_with(&fx, &StagingHost::new(Behaviour::Install));
        assert_eq!(fx.only_refusal(), RefusalReason::ScopeNotGranted);
    }

    #[test]
    fn a_host_that_is_not_the_daemons_start_leaves_it_queued_and_uncounted() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        let request_digest = request.digest().unwrap();
        // The inbox file is named by the digest of the request's bytes; the
        // attempts and pending records by the request's own digest.
        let name = fx.drop_request(&request);

        let report = fx.run();
        assert!(report.applied.is_empty());
        assert_eq!(
            report.stopped,
            Some(StopReason::WaitsForDaemonStart {
                operation: OPERATION.to_owned(),
                request_digest: request_digest.clone(),
            })
        );
        // Nothing was counted or recorded, and the request is still queued.
        assert_eq!(fx.store.attempts(&request_digest), 0);
        assert!(fx.store.load_pending(&request_digest).unwrap().is_none());
        assert!(fx.refusals().is_empty());
        assert_eq!(fx.inbox_names(), [format!("{name}.json")]);
        assert_eq!(fx.ledger().last_sequence, 0);
        assert!(
            report.log_lines().iter().any(|line| line
                == &format!(
                    "offline-operations: waits for the daemon's start: {OPERATION} request {request_digest} is applied only by the daemon's own startup"
                )),
            "{:?}",
            report.log_lines()
        );

        // The daemon's startup then reaches the handler, at its first attempt.
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(host.calls.get(), 1);
        assert_eq!(receipt_result(&fx, &request)["outcome"], "applied");
    }

    #[test]
    fn a_fault_under_the_daemons_start_is_still_a_counted_failure() {
        let fx = fixture();
        let digest = stage(&fx, "site", b"hello");
        let request = fx.sign(apply_body(&fx, "site", &digest, None));
        let request_digest = request.digest().unwrap();
        fx.drop_request(&request);
        let report = run_with(&fx, &StagingHost::new(Behaviour::Fault));
        assert!(
            matches!(report.stopped, Some(StopReason::HandlerFailed { .. })),
            "{:?}",
            report.stopped
        );
        assert_eq!(fx.store.attempts(&request_digest), 1);
        assert!(
            report
                .log_lines()
                .iter()
                .any(|line| line.starts_with(&format!(
                    "offline-operations: stopped: handler failed: {OPERATION} request {request_digest}: "
                ))),
            "{:?}",
            report.log_lines()
        );
    }

    /// Stage each named bundle with distinct content and [`RECORD_HASH`], and
    /// return `(name, staged digest)` in the order given.
    fn stage_plan(fx: &Fixture, names: &[&str]) -> Vec<(String, String)> {
        names
            .iter()
            .map(|name| {
                let digest = stage_with_record_hash(
                    fx,
                    name,
                    format!("content of {name}").as_bytes(),
                    Some(RECORD_HASH),
                );
                ((*name).to_owned(), digest)
            })
            .collect()
    }

    fn plan_arguments(
        fx: &Fixture,
        stages: &[(String, String)],
        expected: Option<String>,
    ) -> Value {
        let expected = expected.unwrap_or_else(|| {
            let pairs: Vec<(&str, &str)> = stages
                .iter()
                .map(|(name, digest)| (name.as_str(), digest.as_str()))
                .collect();
            bundle_set_after_plan(&installed_bundle_names(fx.path()).unwrap(), &pairs).unwrap()
        });
        json!({
            "bundles": stages
                .iter()
                .map(|(name, digest)| json!({
                    "name": name,
                    "staged_digest": digest,
                    "record_hash": RECORD_HASH,
                    "replace": false,
                    "allow_rollback": false,
                }))
                .collect::<Vec<_>>(),
            "expected_bundle_set": expected,
        })
    }

    fn plan_body(
        fx: &Fixture,
        stages: &[(String, String)],
        expected: Option<String>,
    ) -> RequestBody {
        fx.body(PLAN_OPERATION, plan_arguments(fx, stages, expected))
    }

    fn stages_left(fx: &Fixture) -> usize {
        area(fx)
            .list(&fx.node.signing_key().verifying_key())
            .unwrap()
            .len()
    }

    #[test]
    fn a_two_stage_plan_applies_both_in_order_under_one_receipt() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["site", "base"]);
        let request = fx.sign(plan_body(&fx, &stages, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(report.applied[0].operation, PLAN_OPERATION);
        assert_eq!(
            *host.seen.borrow(),
            [
                ("site".to_owned(), stages[0].1.clone(), false),
                ("base".to_owned(), stages[1].1.clone(), false),
            ]
        );
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "applied");
        let applied = result["applied"].as_array().unwrap();
        assert_eq!(applied.len(), 2);
        for (item, (name, digest)) in applied.iter().zip(&stages) {
            assert_eq!(item["name"], name.as_str());
            assert_eq!(item["staged_digest"], digest.as_str());
            assert_eq!(item["replaced"], false);
            assert_eq!(item["converged"], false);
            assert_eq!(item["stage_removed"], true);
        }
        assert!(result["bundle_set_after"].is_string());
        assert!(result["note"].as_str().unwrap().contains("not_after"));
        assert_eq!(stages_left(&fx), 0);
        assert_eq!(
            installed_bundle_names(fx.path())
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            ["base".to_owned(), "site".to_owned()]
        );
        assert!(fx.inbox_names().is_empty());
    }

    #[test]
    fn only_the_local_operator_may_sign_a_plan_even_with_the_exact_scope() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["site", "base"]);
        let scope = format!("ryeos.offline.{PLAN_OPERATION}");
        let (key, grant) = fx.remote_principal(&[scope.as_str()], SITE, WildcardPolicy::Reject);
        let mut body = fx.remote_body(&key, &grant, SITE, PLAN_OPERATION);
        body.arguments = plan_arguments(&fx, &stages, None);
        fx.drop_request(&SignedRequest::sign(body, &key).unwrap());
        let host = StagingHost::new(Behaviour::Install);
        run_with(&fx, &host);
        assert_eq!(fx.only_refusal(), RefusalReason::LocalSignerOnly);
        assert_eq!(host.calls.get(), 0);
        assert_eq!(stages_left(&fx), 2);
    }

    #[test]
    fn a_host_that_is_not_the_daemons_start_leaves_a_plan_queued_and_uncounted() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["site", "base"]);
        let request = fx.sign(plan_body(&fx, &stages, None));
        let request_digest = request.digest().unwrap();
        let name = fx.drop_request(&request);

        let report = fx.run();
        assert!(report.applied.is_empty());
        assert_eq!(
            report.stopped,
            Some(StopReason::WaitsForDaemonStart {
                operation: PLAN_OPERATION.to_owned(),
                request_digest: request_digest.clone(),
            })
        );
        assert_eq!(fx.store.attempts(&request_digest), 0);
        assert!(fx.store.load_pending(&request_digest).unwrap().is_none());
        assert!(fx.refusals().is_empty());
        assert_eq!(fx.inbox_names(), [format!("{name}.json")]);
        assert_eq!(fx.ledger().last_sequence, 0);
        assert_eq!(stages_left(&fx), 2);
    }

    #[test]
    fn a_plan_naming_a_bundle_installed_with_another_tree_is_refused_before_any_install() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["site", "base"]);
        // `base` is already registered, with an installed tree that is not
        // the staged one.
        let registrations = fx.path().join(".ryeos/node/bundles");
        std::fs::create_dir_all(&registrations).unwrap();
        std::fs::write(registrations.join("base.yaml"), b"kind: node\n").unwrap();
        let tree = fx.path().join(".ryeos/bundles/base");
        std::fs::create_dir_all(&tree).unwrap();
        lillux::atomic_write_with_mode(&tree.join("f.txt"), b"another tree", 0o644).unwrap();
        let request = fx.sign(plan_body(&fx, &stages, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(host.calls.get(), 0);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "refused");
        assert_eq!(result["code"], "bundle_already_installed");
        assert_eq!(stages_left(&fx), 2);
    }

    /// Mark stage `index` of a plan as a replacement.
    fn mark_replace(arguments: &mut Value, index: usize, allow_rollback: bool) {
        arguments["bundles"][index]["replace"] = json!(true);
        arguments["bundles"][index]["allow_rollback"] = json!(allow_rollback);
    }

    #[test]
    fn a_replace_stage_over_an_installed_bundle_reaches_the_host_as_a_lane_update() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base", "site"]);
        // `base` is installed with another tree, which a plain stage refuses
        // and a replacement stage does not.
        install_like_the_host(&fx, "base", b"an older base");
        let mut arguments = plan_arguments(&fx, &stages, None);
        mark_replace(&mut arguments, 0, true);
        let request = fx.sign(fx.body(PLAN_OPERATION, arguments));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(
            *host.modes.borrow(),
            [
                StageReplace::LaneUpdate {
                    allow_rollback: true
                },
                StageReplace::No
            ]
        );
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "applied", "{result}");
        assert_eq!(result["applied"][0]["replaced"], true);
        assert_eq!(result["applied"][1]["replaced"], false);
    }

    #[test]
    fn a_replace_stage_without_allow_rollback_asks_for_no_rollback() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base"]);
        install_like_the_host(&fx, "base", b"an older base");
        let mut arguments = plan_arguments(&fx, &stages, None);
        mark_replace(&mut arguments, 0, false);
        let request = fx.sign(fx.body(PLAN_OPERATION, arguments));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        run_with(&fx, &host);
        assert_eq!(
            *host.modes.borrow(),
            [StageReplace::LaneUpdate {
                allow_rollback: false
            }]
        );
    }

    #[test]
    fn a_replace_stage_for_a_bundle_that_is_not_installed_is_refused_before_any_install() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base", "site"]);
        let mut arguments = plan_arguments(&fx, &stages, None);
        mark_replace(&mut arguments, 1, false);
        let request = fx.sign(fx.body(PLAN_OPERATION, arguments));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(host.calls.get(), 0);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "refused");
        assert_eq!(result["code"], "bundle_not_installed");
        assert!(installed_bundle_names(fx.path()).unwrap().is_empty());
        assert_eq!(stages_left(&fx), 2);
    }

    #[test]
    fn a_refused_update_stops_the_plan_and_names_the_refusal() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base", "site"]);
        install_like_the_host(&fx, "site", b"an older site");
        let mut arguments = plan_arguments(&fx, &stages, None);
        mark_replace(&mut arguments, 1, false);
        let request = fx.sign(fx.body(PLAN_OPERATION, arguments));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::RefuseName(
            "site".to_owned(),
            ApplyRefusalCode::UpdateRollbackRefused,
        ));
        run_with(&fx, &host);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "partially_applied");
        assert_eq!(result["applied"], json!(["base"]));
        assert_eq!(result["refused"]["name"], "site");
        assert_eq!(result["refused"]["code"], "update_rollback_refused");
        assert_eq!(result["still_staged"], json!(["site"]));
    }

    #[test]
    fn a_plan_with_a_wrong_expected_bundle_set_installs_nothing_and_writes_no_marker() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["site", "base"]);
        let request = fx.sign(plan_body(&fx, &stages, Some("0".repeat(64))));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(host.calls.get(), 0);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "refused");
        assert_eq!(result["code"], "bundle_set_mismatch");
        assert_eq!(result["marker_written"], false);
        assert!(installed_bundle_names(fx.path()).unwrap().is_empty());
        let listed = area(&fx)
            .list(&fx.node.signing_key().verifying_key())
            .unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().all(|stage| stage.refusal.is_none()));
    }

    #[test]
    fn a_record_hash_that_is_not_the_stages_is_refused_before_any_install() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["site", "base"]);
        let mut arguments = plan_arguments(&fx, &stages, None);
        // The second stage was pulled from another publication record.
        arguments["bundles"][1]["record_hash"] = json!("d".repeat(64));
        let request = fx.sign(fx.body(PLAN_OPERATION, arguments));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(host.calls.get(), 0);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "refused");
        assert_eq!(result["code"], "stage_record_hash_mismatch");
        assert!(installed_bundle_names(fx.path()).unwrap().is_empty());
        assert_eq!(stages_left(&fx), 2);
    }

    #[test]
    fn a_refused_second_install_leaves_the_first_installed_and_the_rest_staged() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base", "site"]);
        let request = fx.sign(plan_body(&fx, &stages, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::RefuseName(
            "site".to_owned(),
            ApplyRefusalCode::AdmissionRefused,
        ));
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(host.calls.get(), 2);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "partially_applied");
        assert_eq!(result["applied"], json!(["base"]));
        assert_eq!(result["refused"]["name"], "site");
        assert_eq!(result["refused"]["code"], "admission_refused");
        assert_eq!(result["still_staged"], json!(["site"]));
        // The set it reports is the one that stands, not the one the plan
        // expected.
        let now = bundle_set_after_plan(
            &installed_bundle_names(fx.path()).unwrap(),
            &[(stages[0].0.as_str(), stages[0].1.as_str())],
        )
        .unwrap();
        assert_eq!(result["bundle_set_now"], now.as_str());
        assert!(result.get("bundle_set_after").is_none());
        assert_eq!(
            installed_bundle_names(fx.path())
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            ["base".to_owned()]
        );
        // The applied stage is gone and the refused one stays.
        let listed = area(&fx)
            .list(&fx.node.signing_key().verifying_key())
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].record.bundle_name, "site");
    }

    #[test]
    fn a_fault_during_a_plan_is_a_retry_not_a_refusal() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base", "site"]);
        let request = fx.sign(plan_body(&fx, &stages, None));
        fx.drop_request(&request);
        let report = run_with(&fx, &StagingHost::new(Behaviour::Fault));
        assert!(matches!(
            report.stopped,
            Some(StopReason::HandlerFailed { .. })
        ));
        assert_eq!(fx.ledger().last_sequence, 0);
        assert_eq!(stages_left(&fx), 2);
    }

    /// A fault after the first stage is in place is not retried: the request
    /// pins the registrations that install moved. The receipt records the
    /// applied prefix and the rest stays staged.
    #[test]
    fn a_fault_after_a_stage_is_in_place_records_the_prefix_and_is_not_retried() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base", "site"]);
        let request = fx.sign(plan_body(&fx, &stages, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::FaultName("site".into()));
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "partially_applied", "{result}");
        assert_eq!(result["applied"], json!(["base"]));
        assert_eq!(result["refused"]["name"], "site");
        assert_eq!(result["refused"]["code"], "install_fault");
        assert_eq!(result["still_staged"], json!(["site"]));
        assert_eq!(stages_left(&fx), 1);
        assert!(fx.store.pending_digests().unwrap().is_empty());
    }

    /// The crash rerun itself: the first attempt installed the first stage and
    /// removed it, then the process died, leaving its intent record. The next
    /// start resumes through that record (its preconditions are not re-checked,
    /// since the first install changed them) and converges to the whole plan
    /// under one receipt.
    #[test]
    fn an_interrupted_plan_resumes_through_its_intent_record_and_converges() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base", "site"]);
        // Signed before anything was installed, as the first attempt was.
        let request = fx.sign(plan_body(&fx, &stages, None));
        let request_digest = request.digest().unwrap();
        install_like_the_host(&fx, "base", b"content of base");
        area(&fx).remove(&stages[0].1).unwrap();
        let inbox_name = fx.drop_request(&request);
        fx.store
            .save_pending(&Pending {
                request_digest: request_digest.clone(),
                inbox_name,
                request: request.clone(),
                phase: Phase::Running,
                measured_preconditions: BTreeMap::new(),
                result: None,
                discarded_grant_digests: Vec::new(),
                started_at: stamp(-10),
            })
            .unwrap();
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(
            report.applied.len(),
            1,
            "{:?} {:?}",
            report.stopped,
            report.refused
        );
        assert_eq!(
            *host.seen.borrow(),
            [("site".to_owned(), stages[1].1.clone(), false)]
        );
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "applied", "{result}");
        let applied = result["applied"].as_array().unwrap();
        assert_eq!(applied[0]["name"], "base");
        assert_eq!(applied[0]["converged"], true);
        assert_eq!(applied[1]["name"], "site");
        assert_eq!(stages_left(&fx), 0);
        assert_eq!(fx.ledger().last_sequence, 1);
        assert!(fx.store.pending_digests().unwrap().is_empty());
    }

    /// Put the tree a stage holds where an install of it would leave it:
    /// registered, and under `.ryeos/bundles/<name>` with the stage's bytes.
    fn install_like_the_host(fx: &Fixture, name: &str, content: &[u8]) {
        let registrations = fx.path().join(".ryeos/node/bundles");
        std::fs::create_dir_all(&registrations).unwrap();
        std::fs::write(registrations.join(format!("{name}.yaml")), b"kind: node\n").unwrap();
        let tree = fx.path().join(".ryeos/bundles").join(name);
        std::fs::create_dir_all(&tree).unwrap();
        // The stage digest covers mode 0o644 for the file, whatever the umask.
        lillux::atomic_write_with_mode(&tree.join("f.txt"), content, 0o644).unwrap();
        lillux::set_tree_directory_modes(&tree).unwrap();
    }

    #[test]
    fn a_rerun_after_the_first_stage_was_installed_and_removed_converges() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base", "site"]);
        // An earlier run installed the first stage and removed it, then the
        // node died before the second.
        install_like_the_host(&fx, "base", b"content of base");
        area(&fx).remove(&stages[0].1).unwrap();
        // Signed against the node as the rerun finds it: a real rerun
        // resumes through its intent record, which does not re-check the
        // registrations the first install changed.
        let request = fx.sign(plan_body(&fx, &stages, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        // Only the second stage went through the host.
        assert_eq!(
            *host.seen.borrow(),
            [("site".to_owned(), stages[1].1.clone(), false)]
        );
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "applied", "{result}");
        let applied = result["applied"].as_array().unwrap();
        assert_eq!(applied[0]["name"], "base");
        assert_eq!(applied[0]["converged"], true);
        assert_eq!(applied[1]["name"], "site");
        assert_eq!(applied[1]["converged"], false);
        assert_eq!(stages_left(&fx), 0);
    }

    #[test]
    fn a_missing_stage_with_no_matching_installed_bundle_is_not_found() {
        let fx = fixture();
        let stages = stage_plan(&fx, &["base", "site"]);
        // The first stage is gone and what is installed under its name holds
        // other bytes.
        install_like_the_host(&fx, "base", b"other bytes");
        area(&fx).remove(&stages[0].1).unwrap();
        // Signed against the node as the rerun finds it: a real rerun
        // resumes through its intent record, which does not re-check the
        // registrations the first install changed.
        let request = fx.sign(plan_body(&fx, &stages, None));
        fx.drop_request(&request);
        let host = StagingHost::new(Behaviour::Install);
        run_with(&fx, &host);
        assert_eq!(host.calls.get(), 0);
        let result = receipt_result(&fx, &request);
        assert_eq!(result["outcome"], "refused");
        assert_eq!(result["code"], "stage_not_found");
        assert_eq!(stages_left(&fx), 1);
    }

    /// An inhibited node, with an apply queued before an inhibition clear,
    /// both signed against the same head.
    fn inhibited_with_apply_then_clear(fx: &Fixture) -> (SignedRequest, SignedRequest) {
        let state_dir = RuntimeRoot::new(fx.path().to_path_buf()).state();
        crate::lifecycle_marker::inhibit_restart(&state_dir, "test_inhibition", None).unwrap();
        let digest = stage(fx, "site", b"hello");
        let mut apply = apply_body(fx, "site", &digest, None);
        apply.issued_at = stamp(-60);
        let apply = fx.sign(apply);
        let clear = fx.sign(fx.restart_body());
        fx.drop_request(&apply);
        fx.drop_request(&clear);
        (apply, clear)
    }

    #[test]
    fn the_start_pass_applies_a_start_gate_clear_past_a_daemon_only_request() {
        let fx = fixture();
        let (apply, clear) = inhibited_with_apply_then_clear(&fx);
        let apply_digest = apply.digest().unwrap();
        let clear_digest = clear.digest().unwrap();

        // A host that is not the daemon's start: the clear is applied, so the
        // start is not refused, and the apply it passed is refused stale with
        // a detail saying why.
        let report = fx.run();
        assert_eq!(
            report
                .applied
                .iter()
                .map(|applied| applied.operation.as_str())
                .collect::<Vec<_>>(),
            ["node.allow-restart"]
        );
        let state_dir = RuntimeRoot::new(fx.path().to_path_buf()).state();
        assert!(
            crate::lifecycle_marker::read_restart_inhibition(&state_dir)
                .unwrap()
                .is_none()
        );
        let refusals = fx.refusals();
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert_eq!(refusals[0].body.request_digest, apply_digest);
        assert_eq!(refusals[0].body.reason, RefusalReason::StaleLedgerHead);
        assert!(
            refusals[0].body.detail.contains(&format!(
                "superseded by the start-gate clear node.allow-restart request {clear_digest}, applied on the start pass before the daemon ran; sign it again after the start"
            )),
            "{}",
            refusals[0].body.detail
        );
        assert_eq!(fx.store.attempts(&apply_digest), 0);
        assert!(fx.inbox_names().is_empty(), "{:?}", fx.inbox_names());
    }

    #[test]
    fn the_daemons_start_keeps_the_earliest_issued_winner() {
        let fx = fixture();
        let (apply, clear) = inhibited_with_apply_then_clear(&fx);
        let host = StagingHost::new(Behaviour::Install);
        // apply-staged is authority-bearing: the round stops after it, and the
        // clear signed against the old head is refused stale at the next
        // evaluation, with no pass to name.
        let report = run_with(&fx, &host);
        assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
        assert_eq!(report.applied[0].operation, OPERATION);
        assert_eq!(receipt_result(&fx, &apply)["outcome"], "applied");
        let report = run_with(&fx, &host);
        assert!(report.applied.is_empty());
        let refusals = fx.refusals();
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert_eq!(refusals[0].body.request_digest, clear.digest().unwrap());
        assert_eq!(refusals[0].body.reason, RefusalReason::StaleLedgerHead);
        assert!(!refusals[0].body.detail.contains("superseded"));
    }
}

#[test]
fn every_stop_reason_has_a_typed_log_line() {
    let line = |stopped: StopReason| {
        let report = ApplyReport {
            stopped: Some(stopped),
            ..ApplyReport::default()
        };
        report.log_lines().pop().unwrap()
    };
    assert_eq!(
        line(StopReason::AuthorityBearingApplied("node.x".to_owned())),
        "offline-operations: stopped after authority-bearing node.x: further requests wait for the next startup"
    );
    assert_eq!(
        line(StopReason::AloneDeferred("node.x".to_owned())),
        "offline-operations: waits for a later startup: node.x is applied alone and another request came first"
    );
    assert_eq!(
        line(StopReason::WaitsForDaemonStart {
            operation: "node.x".to_owned(),
            request_digest: "abc".to_owned(),
        }),
        "offline-operations: waits for the daemon's start: node.x request abc is applied only by the daemon's own startup"
    );
    assert_eq!(
        line(StopReason::TimeBudget),
        "offline-operations: stopped: the startup's time budget is spent"
    );
    assert_eq!(
        line(StopReason::HandlerFailed {
            operation: "node.x".to_owned(),
            request_digest: "abc".to_owned(),
            error: "boom".to_owned(),
        }),
        "offline-operations: stopped: handler failed: node.x request abc: boom"
    );
}

// ── The credential backup ────────────────────────────────────────────────

fn backup_request(
    fx: &Fixture,
    recipient: &lillux::vault::VaultSecretKey,
    output: &Path,
) -> SignedRequest {
    fx.sign(fx.body(
        "node.credentials.backup",
        json!({
            "recipient": lillux::vault::encode_public_key(&recipient.public_key()),
            "output": output.to_str().unwrap(),
        }),
    ))
}

#[test]
fn a_credential_backup_is_written_once_and_verifies_against_the_node() {
    let fx = fixture();
    let outside = tempfile::tempdir().unwrap();
    let output = outside.path().join("credentials.backup");
    let recovery = lillux::vault::VaultSecretKey::generate();
    fx.drop_request(&backup_request(&fx, &recovery, &output));
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
    let bytes = std::fs::read(&output).unwrap();
    let staging = tempfile::tempdir().unwrap();
    let verified = crate::credential_backup::verify(
        &bytes,
        Some(fx.node.fingerprint()),
        Some(&recovery),
        staging.path(),
    )
    .unwrap();
    assert!(verified.sealed_files_opened);
    assert!(verified.absent_keys.contains(&"authoring".to_owned()));
    assert!(!verified.absent_keys.contains(&"operator".to_owned()));

    // A later backup carries the offline-operation ledger, including the
    // receipt of the first backup, so a restore never starts it empty.
    let second = outside.path().join("second.backup");
    fx.drop_request(&backup_request(&fx, &recovery, &second));
    assert_eq!(fx.run().applied.len(), 1);
    let parsed =
        ryeos_app::credential_backup::parse_backup(&std::fs::read(&second).unwrap()).unwrap();
    let receipts: Vec<&str> = parsed
        .manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .filter(|path| path.starts_with("state/offline-operations/ledger/"))
        .collect();
    assert!(!receipts.is_empty(), "the ledger is carried");
    let staging = tempfile::tempdir().unwrap();
    let verified = crate::credential_backup::verify(
        &std::fs::read(&second).unwrap(),
        Some(fx.node.fingerprint()),
        None,
        staging.path(),
    )
    .unwrap();
    assert_eq!(verified.ledger_last_sequence, Some(1));
}

#[test]
fn a_backed_up_ledger_with_a_bad_receipt_signature_is_refused_without_the_recovery_key() {
    let fx = fixture();
    let outside = tempfile::tempdir().unwrap();
    let recovery = lillux::vault::VaultSecretKey::generate();
    fx.drop_request(&backup_request(
        &fx,
        &recovery,
        &outside.path().join("first.backup"),
    ));
    assert_eq!(fx.run().applied.len(), 1);
    // Damage the one receipt's signature; the backup's manifest then signs
    // over the damaged bytes, so only the ledger check can catch it.
    let receipt_path = fx.store.ledger_dir().join(format!("{:020}.json", 1));
    let mut receipt: Value =
        serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
    let signature = receipt["signature"].as_str().unwrap().to_owned();
    let flipped = if signature.starts_with('A') { "B" } else { "A" };
    receipt["signature"] = Value::String(format!("{flipped}{}", &signature[1..]));
    std::fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let (backup, _) =
        ryeos_app::credential_backup::create_backup(fx.path(), &fx.node, &recovery.public_key())
            .unwrap();
    let staging = tempfile::tempdir().unwrap();
    ryeos_app::credential_backup::verify_backup(
        &backup,
        Some(fx.node.fingerprint()),
        None,
        staging.path(),
    )
    .expect("the backup's own checks pass: the manifest signs the damaged bytes");
    let staging = tempfile::tempdir().unwrap();
    let error = crate::credential_backup::verify(
        &backup,
        Some(fx.node.fingerprint()),
        None,
        staging.path(),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("credential_backup_record_invalid"),
        "{error:#}"
    );
}

#[test]
fn a_credential_backup_inside_the_app_root_or_over_a_file_is_refused() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let inside = fx.path().join("credentials.backup");
    fx.drop_request(&backup_request(&fx, &recovery, &inside));
    assert!(fx.run().applied.is_empty());
    assert!(!inside.exists());

    let outside = tempfile::tempdir().unwrap();
    let occupied = outside.path().join("occupied.backup");
    std::fs::write(&occupied, b"not a backup").unwrap();
    fx.drop_request(&backup_request(&fx, &recovery, &occupied));
    assert!(fx.run().applied.is_empty());
    assert_eq!(std::fs::read(&occupied).unwrap(), b"not a backup");
}

#[test]
fn a_backup_signed_whole_by_another_node_is_refused_against_the_original_pin() {
    // Another node signs everything itself: identity, ledger and manifest. It
    // verifies under its own key, and never against the original node's pin,
    // which is checked before the ledger is walked.
    let original = fixture();
    let other = fixture();
    let outside = tempfile::tempdir().unwrap();
    let recovery = lillux::vault::VaultSecretKey::generate();
    for (index, fx) in [&other, &other].into_iter().enumerate() {
        let output = outside.path().join(format!("other-{index}.backup"));
        fx.drop_request(&backup_request(fx, &recovery, &output));
        assert_eq!(fx.run().applied.len(), 1);
    }
    let bytes = std::fs::read(outside.path().join("other-1.backup")).unwrap();
    let staging = tempfile::tempdir().unwrap();
    let own = crate::credential_backup::verify(
        &bytes,
        Some(other.node.fingerprint()),
        None,
        staging.path(),
    )
    .unwrap();
    assert_eq!(own.ledger_last_sequence, Some(1));
    let staging = tempfile::tempdir().unwrap();
    let error = crate::credential_backup::verify(
        &bytes,
        Some(original.node.fingerprint()),
        None,
        staging.path(),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("credential_backup_pin_mismatch"),
        "{error:#}"
    );
    let staging = tempfile::tempdir().unwrap();
    let unpinned = crate::credential_backup::verify(&bytes, None, None, staging.path()).unwrap();
    assert!(
        !unpinned.node_pinned,
        "without a pin the ledger result is consistency only"
    );
}

// ── The credential restore ───────────────────────────────────────────────

fn backup_of(fx: &Fixture, recovery: &lillux::vault::VaultSecretKey) -> Vec<u8> {
    ryeos_app::credential_backup::create_backup(fx.path(), &fx.node, &recovery.public_key())
        .unwrap()
        .0
}

fn export_of(fx: &Fixture) -> Vec<u8> {
    let staging = tempfile::tempdir().unwrap();
    ryeos_app::credential_backup::create_revocation_export(fx.path(), &fx.node, staging.path())
        .unwrap()
        .0
}

/// An app root with a state dir and no node key, as a removed node leaves it.
fn fresh_node() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(RuntimeRoot::new(root.path().to_path_buf()).state()).unwrap();
    root
}

fn restore_onto(
    target: &Path,
    backup: &[u8],
    recovery: &lillux::vault::VaultSecretKey,
    pinned: &str,
    exports: &[Vec<u8>],
    without_revocations_export: bool,
) -> anyhow::Result<Value> {
    let staging = tempfile::tempdir().unwrap();
    crate::credential_restore::restore(crate::credential_restore::RestoreRequest {
        app_root: target,
        backup,
        recovery,
        pinned,
        exports,
        without_revocations_export,
        staging: staging.path(),
    })
}

fn node_of(target: &Path) -> NodeIdentity {
    NodeIdentity::load(&RuntimeRoot::new(target.to_path_buf()).node_signing_key_path()).unwrap()
}

/// Whether `key`'s grant on `target` authenticates: present, signed by the
/// node and not tombstoned.
fn live_on(target: &Path, key: &SigningKey) -> bool {
    matches!(
        ryeos_node_runtime::identity::load_verified_authorized_key(
            &fingerprint(key),
            &authorized_keys_dir(target),
            &node_of(target),
        ),
        Ok(Some(_))
    )
}

fn revoke(fx: &Fixture, key: &SigningKey) {
    fx.drop_request(&revoke_request(fx, &fingerprint(key), "test revoke"));
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", report.stopped);
}

fn grant_file(key: &SigningKey) -> String {
    format!("node/auth/authorized_keys/{}.toml", fingerprint(key))
}

#[test]
fn a_restore_onto_a_removed_node_brings_back_live_grants_and_never_a_revoked_one() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let (member, _) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let (revoked, _) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    revoke(&fx, &revoked);
    let backup = backup_of(&fx, &recovery);

    let target = fresh_node();
    let outcome = restore_onto(
        target.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        true,
    )
    .unwrap();
    assert_eq!(node_of(target.path()).fingerprint(), fx.node.fingerprint());
    assert!(live_on(target.path(), &member));
    assert!(!live_on(target.path(), &revoked));
    assert_eq!(outcome["resumed"], json!(false));
    assert_eq!(
        outcome["stated_limits"].as_array().unwrap().len(),
        crate::credential_restore::STATED_LIMITS.len()
    );

    // The receipt is signed by the restored node and says what was done.
    let receipt = crate::credential_restore::read_receipt(
        target.path(),
        node_of(target.path()).verifying_key(),
    )
    .unwrap()
    .expect("a receipt");
    assert!(receipt.body.without_revocations_export);
    assert!(
        receipt
            .body
            .plan
            .restored_grants
            .contains(&grant_file(&member))
    );
    assert!(receipt.body.backup_age_secs < 600);
    let detail = receipt
        .body
        .restored_grants
        .iter()
        .find(|grant| grant.path == grant_file(&member))
        .expect("the restored grant's detail");
    assert_eq!(detail.fingerprint, fingerprint(&member));
    assert!(
        receipt
            .body
            .keys_restored
            .iter()
            .any(|path| path.starts_with("node/identity/"))
    );
    // The ledger carried the revoke and gained the restore's own entry.
    let last = last_receipt(target.path(), &node_of(target.path()))
        .unwrap()
        .unwrap();
    assert_eq!(last.body.request.body.operation, RESTORE_OPERATION);
    assert_eq!(last.body.sequence, fx.ledger().last_sequence + 1);
    crate::credential_restore::require_no_unfinished_restore(target.path()).unwrap();
}

#[test]
fn a_fresh_restore_with_no_export_needs_the_operator_to_accept_the_risk() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let backup = backup_of(&fx, &recovery);
    let target = fresh_node();
    let error = restore_onto(
        target.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        false,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("restore_revocations_export_required"),
        "{error:#}"
    );
    assert!(
        !RuntimeRoot::new(target.path().to_path_buf())
            .node_signing_key_path()
            .exists()
    );
    crate::credential_restore::require_no_unfinished_restore(target.path()).unwrap();
}

#[test]
fn a_restore_needs_the_pinned_node_its_recovery_key_and_the_same_identity() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let backup = backup_of(&fx, &recovery);
    let target = fresh_node();
    let refused = |pinned: &str, recovery: &lillux::vault::VaultSecretKey| {
        format!(
            "{:#}",
            restore_onto(target.path(), &backup, recovery, pinned, &[], true).unwrap_err()
        )
    };
    let other_pin = format!("fp:{}", "0".repeat(64));
    assert!(refused(&other_pin, &recovery).contains("credential_backup_pin_mismatch"));
    let other_recovery = lillux::vault::VaultSecretKey::generate();
    assert!(
        refused(fx.node.fingerprint(), &other_recovery)
            .contains("credential_backup_recipient_mismatch")
    );
    assert!(
        !RuntimeRoot::new(target.path().to_path_buf())
            .node_signing_key_path()
            .exists()
    );

    // A node with another identity is never overwritten.
    let other = fixture();
    let error = restore_onto(
        other.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        true,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("restore_identity_mismatch"),
        "{error:#}"
    );
    assert_eq!(
        node_of(other.path()).fingerprint(),
        other.node.fingerprint()
    );
}

#[test]
fn a_grant_revoked_after_the_backup_stays_revoked_when_the_export_is_supplied() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let (member, _) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let backup = backup_of(&fx, &recovery);
    revoke(&fx, &member);
    let export = export_of(&fx);

    let with_export = fresh_node();
    restore_onto(
        with_export.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        std::slice::from_ref(&export),
        false,
    )
    .unwrap();
    assert!(!live_on(with_export.path(), &member));

    // Without the export the operator accepted the risk: the grant is back,
    // and the receipt says so with the backup's age.
    let without = fresh_node();
    restore_onto(
        without.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        true,
    )
    .unwrap();
    assert!(live_on(without.path(), &member));
    let receipt = crate::credential_restore::read_receipt(
        without.path(),
        node_of(without.path()).verifying_key(),
    )
    .unwrap()
    .unwrap();
    assert!(receipt.body.without_revocations_export);
    assert!(receipt.body.exports.is_empty());
}

#[test]
fn a_newer_revoke_and_a_newer_grant_on_the_target_survive_restoring_an_older_backup() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let (member, _) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let backup = backup_of(&fx, &recovery);
    revoke(&fx, &member);
    let (newer, _) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);

    restore_onto(
        fx.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        false,
    )
    .unwrap();
    assert!(!live_on(fx.path(), &member));
    assert!(live_on(fx.path(), &newer));
    let receipt = crate::credential_restore::read_receipt(fx.path(), fx.node.verifying_key())
        .unwrap()
        .unwrap();
    assert!(
        receipt
            .body
            .plan
            .tombstoned_grants
            .contains(&grant_file(&member))
    );
    assert_eq!(receipt.body.plan.offline_ledger.source, "target");
}

#[test]
fn an_interrupted_restore_refuses_start_and_apply_and_finishes_when_run_again() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let (member, _) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
    let backup = backup_of(&fx, &recovery);
    let target = fresh_node();

    // Stop after the first planned file, long before the grants, which are
    // written last.
    crate::credential_restore::STOP_AFTER_FILES.with(|stop| stop.set(Some(1)));
    let stopped = restore_onto(
        target.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        true,
    );
    crate::credential_restore::STOP_AFTER_FILES.with(|stop| stop.set(None));
    assert!(stopped.is_err());
    assert!(
        !target
            .path()
            .join(ryeos_engine::AI_DIR)
            .join(grant_file(&member))
            .exists()
    );
    let unfinished = format!(
        "{:#}",
        crate::credential_restore::require_no_unfinished_restore(target.path()).unwrap_err()
    );
    assert!(unfinished.contains("restore_unfinished"), "{unfinished}");
    let apply = apply_pending_offline_operations(target.path(), &BareHost).unwrap_err();
    assert!(
        format!("{apply:#}").contains("restore_unfinished"),
        "{apply:#}"
    );

    // Another backup does not take over the unfinished restore.
    let other_recovery = lillux::vault::VaultSecretKey::generate();
    let other_backup = backup_of(&fx, &other_recovery);
    let error = restore_onto(
        target.path(),
        &other_backup,
        &other_recovery,
        fx.node.fingerprint(),
        &[],
        true,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("restore_journal_mismatch"),
        "{error:#}"
    );

    let finished = restore_onto(
        target.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        true,
    )
    .unwrap();
    assert_eq!(finished["resumed"], json!(true));
    assert!(live_on(target.path(), &member));
    crate::credential_restore::require_no_unfinished_restore(target.path()).unwrap();
    // The receipt records the first plan's choices.
    let receipt = crate::credential_restore::read_receipt(
        target.path(),
        node_of(target.path()).verifying_key(),
    )
    .unwrap()
    .unwrap();
    assert!(
        receipt
            .body
            .plan
            .restored_grants
            .contains(&grant_file(&member))
    );
}

#[test]
fn a_one_use_grant_spent_before_the_backup_stays_spent_after_a_restore() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let grant = lillux::sha256_hex(b"grant");
    let first = lillux::sha256_hex(b"first");
    let second = lillux::sha256_hex(b"second");
    assert!(matches!(
        spend_grant_use(fx.path(), &fx.node, &grant, &first, LINK_SCOPE, 1).unwrap(),
        Ok(Claim::Claimed)
    ));
    let backup = backup_of(&fx, &recovery);
    let target = fresh_node();
    restore_onto(
        target.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        true,
    )
    .unwrap();
    let refused = spend_grant_use(
        target.path(),
        &node_of(target.path()),
        &grant,
        &second,
        LINK_SCOPE,
        1,
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(refused.reason, RefusalReason::GrantUsesExhausted);
}

#[test]
fn a_use_after_the_backup_stays_spent_after_a_restore_with_the_export() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let grant = lillux::sha256_hex(b"grant");
    let first = lillux::sha256_hex(b"first");
    let second = lillux::sha256_hex(b"second");
    let backup = backup_of(&fx, &recovery);
    assert!(matches!(
        spend_grant_use(fx.path(), &fx.node, &grant, &first, LINK_SCOPE, 1).unwrap(),
        Ok(Claim::Claimed)
    ));
    let export = export_of(&fx);
    let target = fresh_node();
    restore_onto(
        target.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        std::slice::from_ref(&export),
        false,
    )
    .unwrap();
    let refused = spend_grant_use(
        target.path(),
        &node_of(target.path()),
        &grant,
        &second,
        LINK_SCOPE,
        1,
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(refused.reason, RefusalReason::GrantUsesExhausted);
}

#[test]
fn a_request_applied_before_the_backup_is_refused_as_a_replay_after_a_restore() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let request = fx.sign(fx.restart_body());
    fx.drop_request(&request);
    assert_eq!(fx.run().applied.len(), 1);
    let backup = backup_of(&fx, &recovery);
    restore_onto(
        fx.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        false,
    )
    .unwrap();
    fx.drop_request(&request);
    assert!(fx.run().applied.is_empty());
    assert_eq!(fx.only_refusal(), RefusalReason::Replayed);
}

#[test]
fn a_request_signed_against_the_head_before_a_restore_is_refused_stale() {
    let fx = fixture();
    let recovery = lillux::vault::VaultSecretKey::generate();
    let backup = backup_of(&fx, &recovery);
    // Signed against the head the node holds now, and not yet applied.
    let request = fx.sign(fx.restart_body());
    restore_onto(
        fx.path(),
        &backup,
        &recovery,
        fx.node.fingerprint(),
        &[],
        false,
    )
    .unwrap();
    assert_eq!(fx.ledger().last_sequence, 1, "the restore's own entry");
    fx.drop_request(&request);
    assert!(fx.run().applied.is_empty());
    assert_eq!(fx.only_refusal(), RefusalReason::StaleLedgerHead);
}
