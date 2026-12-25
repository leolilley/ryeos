//! A node policy member edited by hand on a stopped node: the start refuses
//! it unless a request the one check admits republishes it, and refuses an
//! older generation put back, naming the files.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_engine::roots::RuntimeRoot;
use ryeos_node_runtime::authority_log::AuthorityLog;
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};
use serde_json::{Value, json};

use super::policy::{NODE_POLICIES_DIR, queue_policy_edit, read_policy_edit};
use super::{EditRefusal, policy};
use crate::offline_operation::host::BareHost;
use crate::offline_operation::{deliver, facts, sign, table};

const SECTION: &str = "ingest_ignore";
const EDITED: &str = "schema: 2\npatterns:\n  - \"*.trace\"\n";
const LATER: &str = "schema: 2\npatterns:\n  - \"*.tmp\"\n  - \"*.trace\"\n";
const POLICY_APPLY_SCOPE: &str = "ryeos.offline.node.policy-apply";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("bundles").is_dir())
        .expect("workspace root with bundles/ directory")
        .to_path_buf()
}

pub(in crate::offline_operation) struct Node {
    _tmp: tempfile::TempDir,
    pub(in crate::offline_operation) root: PathBuf,
    node: NodeIdentity,
    pub(super) operator: Ed25519SigningKey,
}

pub(in crate::offline_operation) fn initialized() -> Node {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("state");
    crate::init::run_init(&crate::InitOptions {
        app_root: root.clone(),
        bind: None,
        uds_path: None,
        source_dir: workspace_root().join("bundles"),
        trust_files: vec![workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml")],
        node_profile: Some("standard".to_owned()),
        host_class: Some("local".to_owned()),
        substrate_identity: Some(
            crate::SubstrateIdentity::new(
                format!("sha256:{}", "1".repeat(64)),
                1,
                Some("standard".to_owned()),
                Some("local".to_owned()),
            )
            .unwrap(),
        ),
        replace_node_policy_generation: false,
        policy_carry: Default::default(),
        replace_substrate_identity: false,
        confirm_substrate_identity_replacement: false,
        invalidate_bindings: Vec::new(),
        skip_preflight: true,
    })
    .expect("initial generation");
    let node = NodeIdentity::load(&RuntimeRoot::new(root.clone()).node_signing_key_path()).unwrap();
    let operator = lillux::crypto::load_signing_key(
        &RuntimeRoot::new(root.clone()).operator_signing_key_path(),
    )
    .unwrap();
    Node {
        _tmp: tmp,
        root,
        node,
        operator,
    }
}

impl Node {
    fn member(&self, section: &str) -> PathBuf {
        self.root
            .join(NODE_POLICIES_DIR)
            .join(format!("{section}.yaml"))
    }

    /// Write `body` over the member by hand, as an editor would: the
    /// node's signature line goes, the body is the new text.
    fn edit(&self, section: &str, body: &str) {
        std::fs::write(self.member(section), body).unwrap();
    }

    /// What the next start does: apply queued requests, then settle.
    pub(super) fn start(&self) -> anyhow::Result<crate::offline_operation::StartSettle> {
        let report =
            crate::offline_operation::apply_pending_offline_operations(&self.root, &BareHost)
                .unwrap();
        assert!(report.skipped.is_none(), "{:?}", report.skipped);
        let lock = StateLock::acquire(&default_lock_path(&self.root)).unwrap();
        crate::offline_operation::settle_authority_acts(&self.root, &lock)
    }

    pub(in crate::offline_operation) fn apply_report(
        &self,
    ) -> crate::offline_operation::apply::ApplyReport {
        crate::offline_operation::apply_pending_offline_operations(&self.root, &BareHost).unwrap()
    }

    fn log(&self) -> AuthorityLog {
        AuthorityLog::open_read(&self.root, self.node.verifying_key()).unwrap()
    }

    pub(super) fn policy_changes(&self) -> usize {
        self.log()
            .entries()
            .iter()
            .filter(|entry| entry.envelope.kind == "policy_change")
            .count()
    }

    fn logged(&self) -> BTreeMap<String, String> {
        policy::logged_node_policies(&self.root).unwrap().unwrap()
    }

    fn live(&self) -> BTreeMap<String, String> {
        ryeos_node_runtime::act_applier::tree_members(&self.root.join(NODE_POLICIES_DIR))
            .unwrap()
            .unwrap()
    }

    pub(super) fn body(&self, section: &str) -> Value {
        ryeos_node_runtime::node_policy::generation::load_signed_policy_member(
            &self.root, &self.node, section,
        )
        .unwrap()
    }

    /// Queue a request the node's operator signs, against the facts the node
    /// stands at.
    pub(in crate::offline_operation) fn operator_request(
        &self,
        operation: &str,
        arguments: Value,
        inputs: BTreeMap<String, Vec<u8>>,
    ) {
        let signer = lillux::signature::compute_fingerprint(&self.operator.public_key());
        let report = deliver::facts_report(&self.root, &self.node, Some(&signer)).unwrap();
        let spec = table::lookup(operation).unwrap();
        let mut pins = BTreeMap::new();
        for fact in facts::MANDATORY_FACTS.iter().chain(spec.preconditions) {
            pins.insert(
                (*fact).to_owned(),
                report["facts"][*fact].as_str().unwrap().to_owned(),
            );
        }
        let delivery = sign::sign_request_now(
            sign::SignDraft {
                node_fingerprint: self.node.fingerprint().to_owned(),
                operation: operation.to_owned(),
                arguments,
                inputs,
                expected_result: BTreeMap::new(),
                pins,
                limits: crate::offline_operation::limits::from_report(&report).unwrap(),
                lifetime_minutes: None,
                grant: sign::signer_authority(&report, &signer).unwrap(),
            },
            &self.operator,
        )
        .unwrap();
        deliver::accept(
            &self.root,
            &self.node,
            &signer,
            &delivery.request,
            &delivery.input_bytes().unwrap(),
            lillux::time::unix_secs_now(),
            true,
        )
        .unwrap();
    }

    /// A key on this machine holding only the policy-apply scope, with an
    /// identity the node's signer registry resolves.
    pub(super) fn local_holder(&self, scope: &str) -> Ed25519SigningKey {
        let key = lillux::crypto::generate_signing_key();
        let document = ryeos_engine::trust::PublisherTrustDoc {
            public_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
            ),
            fingerprint: lillux::signature::compute_fingerprint(&key.public_key()),
            owner: "policy-editor".to_owned(),
        }
        .to_toml()
        .into_bytes();
        self.operator_request(
            "node.trust.pin",
            json!({ "role": "project_author", "spaces": [], "kinds": [], "projects": ["own:p"] }),
            BTreeMap::from([("signer".to_owned(), document)]),
        );
        let report = self.apply_report();
        assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
        ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
            &crate::offline_operation::envelope::authorized_keys_dir(&self.root),
            &lillux::signature::compute_fingerprint(&key.public_key()),
            &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "policy editor",
                &[scope.to_owned()],
            ),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            &self.node,
            ryeos_node_runtime::identity::WildcardPolicy::Reject,
            false,
            None,
            true,
        )
        .unwrap();
        key
    }

    /// Edit `section` to `body` and queue it as `key`.
    fn edit_and_queue(
        &self,
        section: &str,
        body: &str,
        key: &Ed25519SigningKey,
    ) -> policy::QueuedPolicyEdit {
        self.edit(section, body);
        let edit = read_policy_edit(&self.root, &self.member(section))
            .unwrap()
            .expect("a policy member");
        queue_policy_edit(&self.root, &edit, key).unwrap()
    }
}

fn refusal(error: &anyhow::Error) -> EditRefusal {
    error
        .downcast_ref::<EditRefusal>()
        .unwrap_or_else(|| panic!("not an edit refusal: {error:#}"))
        .clone()
}

fn yaml(text: &str) -> Value {
    serde_yaml::from_str(text).unwrap()
}

#[test]
fn an_operators_queued_edit_is_taken_as_one_logged_act() {
    let node = initialized();
    let queued = node.edit_and_queue(SECTION, EDITED, &node.operator);
    assert!(!queued.already_queued);
    node.start().unwrap();
    assert_eq!(node.policy_changes(), 1, "one logged act");
    assert_eq!(
        node.body(SECTION),
        yaml(EDITED),
        "the generation holds the edit"
    );
    assert_eq!(
        node.logged(),
        node.live(),
        "the head records the files published"
    );
    let completion = crate::verify_init_completion(&node.root).unwrap().unwrap();
    assert_eq!(
        completion.policy_generation_digest,
        queued.policy_generation
    );
    // The next start finds nothing to do.
    node.start().unwrap();
    assert_eq!(node.policy_changes(), 1);
}

#[test]
fn a_hand_edit_with_no_request_refuses_the_start_naming_the_file() {
    let node = initialized();
    node.edit_and_queue(SECTION, EDITED, &node.operator);
    node.start().unwrap();
    node.edit(SECTION, LATER);
    let error = node.start().unwrap_err();
    let EditRefusal::PolicyNotLogged { files } = refusal(&error) else {
        panic!("{error:#}");
    };
    assert_eq!(files, vec![format!("{NODE_POLICIES_DIR}/{SECTION}.yaml")]);
    assert_eq!(refusal(&error).code(), "node_space_policy_not_logged");
}

#[test]
fn an_older_generation_put_back_is_refused_at_start() {
    let node = initialized();
    node.edit_and_queue(SECTION, EDITED, &node.operator);
    node.start().unwrap();
    let older = std::fs::read(node.member(SECTION)).unwrap();
    node.edit_and_queue(SECTION, LATER, &node.operator);
    node.start().unwrap();
    assert_eq!(node.body(SECTION), yaml(LATER));
    // The older member is node-signed, so only the head can tell.
    std::fs::write(node.member(SECTION), &older).unwrap();
    let error = node.start().unwrap_err();
    assert_eq!(refusal(&error).code(), "node_space_policy_not_logged");
    assert_eq!(node.policy_changes(), 2);
}

#[test]
fn a_member_other_than_the_requested_one_must_be_the_logged_file() {
    let node = initialized();
    node.edit_and_queue(SECTION, EDITED, &node.operator);
    node.start().unwrap();
    // A request for one section does not carry a second member changed
    // beside it into the generation.
    let other = node
        .live()
        .keys()
        .find(|name| *name != &format!("{SECTION}.yaml") && !name.starts_with('_'))
        .cloned()
        .unwrap();
    let other_path = node.root.join(NODE_POLICIES_DIR).join(&other);
    let other_text = std::fs::read_to_string(&other_path).unwrap();
    let edit = read_policy_edit(&node.root, &node.member(SECTION))
        .unwrap()
        .unwrap();
    std::fs::write(&other_path, format!("{other_text}\n# changed\n")).unwrap();
    node.edit(SECTION, LATER);
    let edit = policy::PolicyEdit {
        body: LATER.as_bytes().to_vec(),
        ..edit
    };
    let refused = queue_policy_edit(&node.root, &edit, &node.operator).unwrap_err();
    assert!(
        format!("{refused:#}").contains("node_space_policy_not_logged"),
        "{refused:#}"
    );
}

#[test]
fn a_holder_that_is_not_the_operator_has_its_edit_taken() {
    let node = initialized();
    let holder = node.local_holder(POLICY_APPLY_SCOPE);
    let queued = node.edit_and_queue(SECTION, EDITED, &holder);
    assert_eq!(
        queued.signer,
        lillux::signature::compute_fingerprint(&holder.public_key())
    );
    node.start().unwrap();
    assert_eq!(node.policy_changes(), 1);
    assert_eq!(node.body(SECTION), yaml(EDITED));
    // The completion is resealed by the node under its own key, and
    // verifies.
    let completion = crate::verify_init_completion(&node.root).unwrap().unwrap();
    assert_eq!(
        completion.policy_generation_digest,
        queued.policy_generation
    );
}

#[test]
fn a_key_without_the_scope_is_refused_and_its_edit_stops_the_start() {
    let node = initialized();
    node.edit_and_queue(SECTION, EDITED, &node.operator);
    node.start().unwrap();
    // A key the node holds no grant for cannot sign against its facts.
    let stranger = lillux::crypto::generate_signing_key();
    node.edit(SECTION, LATER);
    let edit = read_policy_edit(&node.root, &node.member(SECTION))
        .unwrap()
        .unwrap();
    let refused = queue_policy_edit(&node.root, &edit, &stranger).unwrap_err();
    assert!(
        format!("{refused:#}").contains("offline_operation_signer_ungranted"),
        "{refused:#}"
    );
    // A key holding another scope is refused by the one check when the
    // request is delivered; the edit it left then stops the start.
    let other = node.local_holder("ryeos.offline.node.allow-restart");
    let refused = queue_policy_edit(&node.root, &edit, &other).unwrap_err();
    assert!(
        format!("{refused:#}").contains("the node refused the request"),
        "{refused:#}"
    );
    let error = node.start().unwrap_err();
    let EditRefusal::PolicyNotLogged { files } = refusal(&error) else {
        panic!("{error:#}");
    };
    assert_eq!(files, vec![format!("{NODE_POLICIES_DIR}/{SECTION}.yaml")]);
    assert_eq!(
        node.policy_changes(),
        1,
        "the refused request wrote nothing"
    );
}

#[test]
fn a_request_whose_member_changed_again_after_signing_is_refused() {
    let node = initialized();
    node.edit_and_queue(SECTION, EDITED, &node.operator);
    node.start().unwrap();
    // Queued for one body, then the file changes again before the start:
    // the files it was signed against are no longer the node's.
    let stale = node.edit_and_queue(SECTION, LATER, &node.operator);
    node.edit(SECTION, "schema: 2\npatterns: []\n");
    let report = node.apply_report();
    assert!(
        report
            .refused
            .iter()
            .any(|refused| refused.request_digest == stale.request_digest),
        "{:?}",
        report.refused
    );
    let lock = StateLock::acquire(&default_lock_path(&node.root)).unwrap();
    let error = crate::offline_operation::settle_authority_acts(&node.root, &lock).unwrap_err();
    assert_eq!(refusal(&error).code(), "node_space_policy_not_logged");
    assert_eq!(node.policy_changes(), 1);
}

#[test]
fn the_same_request_delivered_again_is_refused_as_a_replay() {
    let node = initialized();
    let queued = node.edit_and_queue(SECTION, EDITED, &node.operator);
    node.start().unwrap();
    let again = deliver::accept(
        &node.root,
        &node.node,
        &queued.signer,
        &queued.request,
        &queued.inputs,
        lillux::time::unix_secs_now(),
        true,
    );
    assert!(
        matches!(
            &again,
            Err(deliver::DeliveryError::Refused(refusal))
                if refusal.reason == crate::offline_operation::contract::RefusalReason::Replayed
        ),
        "{:?}",
        again.err().map(|error| match error {
            deliver::DeliveryError::Refused(refusal) => format!("{refusal}"),
            deliver::DeliveryError::Failed(error) => format!("{error:#}"),
        })
    );
    assert_eq!(node.policy_changes(), 1);
}
