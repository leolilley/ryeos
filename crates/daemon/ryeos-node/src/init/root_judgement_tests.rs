use std::path::Path;

use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::act_applier::Applier;
use ryeos_node_runtime::identity::{
    AuthorizedBy, GrantContent, GrantExpiry, GrantTerms, Issuance, WildcardPolicy,
};
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};
use serde_json::json;

use ryeos_node_runtime::authority_log::AuthorityLog;

use super::*;
use crate::apply_authority::{Authority, test_request};

struct Node {
    root: tempfile::TempDir,
    key: Ed25519SigningKey,
}

fn fp(key: &Ed25519SigningKey) -> String {
    ryeos_engine::trust::compute_fingerprint(&key.public_key())
}

fn retention() -> ryeos_node_runtime::authority_log::trim::Retention {
    ryeos_node_runtime::authority_log::trim::Retention {
        body_retention_secs: 1_000,
        envelope_retention_secs: 1_000,
        max_bytes: 1 << 30,
    }
}

impl Node {
    /// A node with an identity and an authority log that holds its genesis.
    fn new() -> Self {
        use base64::Engine as _;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".ryeos/node/identity");
        std::fs::create_dir_all(&dir).unwrap();
        let key = lillux::crypto::create_signing_key(&dir.join("private_key.pem")).unwrap();
        let vk = key.public_key();
        let doc = json!({
            "kind": "identity/v1",
            "principal_id": format!("fp:{}", fp(&key)),
            "signing_key": format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes())
            ),
        });
        std::fs::write(dir.join("public-identity.json"), doc.to_string()).unwrap();
        let node = Self { root, key };
        let genesis = ryeos_node_runtime::authority_log::Body {
            actor: ryeos_node_runtime::grant_body::test_identity(),
            subject: None,
            act: json!({"issue": "genesis"}),
            before: None,
            after: Some("0".repeat(64)),
        };
        node.applier(&StateLock::acquire(&default_lock_path(node.path())).unwrap())
            .genesis(vec![genesis])
            .unwrap();
        node
    }

    fn path(&self) -> &Path {
        self.root.path()
    }

    fn applier<'a>(&'a self, lock: &'a StateLock) -> Applier<'a> {
        // `retention` is borrowed for the applier's life: leak-free by
        // keeping one per call through a static.
        static RETENTION: std::sync::OnceLock<ryeos_node_runtime::authority_log::trim::Retention> =
            std::sync::OnceLock::new();
        Applier {
            authorized_keys_dir: None,
            app_root: self.path(),
            held: lock,
            node_key: &self.key,
            retention: Some(RETENTION.get_or_init(retention)),
            now: 10,
        }
    }

    fn directory(&self) -> std::path::PathBuf {
        crate::offline_operation::authorized_keys_dir(self.path())
    }

    /// Write the grant of `key` holding `capabilities`; returns its file digest.
    fn grant(&self, key: &Ed25519SigningKey, capabilities: &[&str]) -> String {
        let directory = self.directory();
        std::fs::create_dir_all(&directory).unwrap();
        let fingerprint = fp(key);
        let terms = GrantTerms {
            expires_at: GrantExpiry::None,
            authorized_by: AuthorizedBy::principal_request(&fingerprint, None),
            issued: Issuance::genesis(ryeos_node_runtime::grant_body::test_identity()),
        };
        let capabilities: Vec<String> = capabilities.iter().map(|c| (*c).to_owned()).collect();
        ryeos_node_runtime::identity::write_authorized_key_toml(
            &directory,
            &fingerprint,
            &base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                key.public_key().raw_bytes(),
            ),
            &GrantContent::for_tests("operator", &capabilities),
            "2026-01-01T00:00:00Z",
            &terms,
            &self.key,
            WildcardPolicy::AllowBootstrap,
        )
        .unwrap();
        lillux::sha256_hex(&std::fs::read(directory.join(format!("{fingerprint}.toml"))).unwrap())
    }

    /// Log the grant file of `key` as it stands.
    fn log(&self, key: &Ed25519SigningKey) {
        let lock = StateLock::acquire(&default_lock_path(self.path())).unwrap();
        self.applier(&lock)
            .record_grant_as_it_stands(
                &self.directory(),
                &fp(key),
                &ryeos_node_runtime::grant_body::test_identity(),
            )
            .unwrap();
    }

    fn judge(
        &self,
        authority: &Authority,
        request: Option<&SignedRequest>,
    ) -> Result<Option<PublicKey>> {
        root_signer(
            self.path(),
            &self.key.public_key(),
            authority,
            request,
            None,
            None,
            true,
        )
    }

    fn judge_rotation(
        &self,
        request: &SignedRequest,
        record: &RotationRecord,
    ) -> Result<Option<PublicKey>> {
        root_signer(
            self.path(),
            &self.key.public_key(),
            &rotation_root(request),
            Some(request),
            Some(record),
            None,
            true,
        )
    }

    fn record(&self, request: &SignedRequest) -> RotationRecord {
        rotation_record(
            self.path(),
            &self.key.public_key(),
            &request.digest().unwrap(),
        )
        .unwrap()
    }

    /// Trim the log as its policy does at `now`: bodies older than
    /// `body_secs` go, then envelopes older than `envelope_secs` behind a
    /// checkpoint.
    fn trim(&self, now: u64, body_secs: u64, envelope_secs: u64) {
        let lock = StateLock::acquire(&default_lock_path(self.path())).unwrap();
        let retention = ryeos_node_runtime::authority_log::trim::Retention {
            body_retention_secs: body_secs,
            envelope_retention_secs: envelope_secs,
            max_bytes: 1 << 30,
        };
        Applier {
            authorized_keys_dir: None,
            app_root: self.path(),
            held: &lock,
            node_key: &self.key,
            retention: Some(&retention),
            now,
        }
        .checkpoint(&ryeos_node_runtime::grant_body::test_identity())
        .unwrap();
    }
}

fn key_root(key: &Ed25519SigningKey, grant_digest: &str) -> Authority {
    Authority::Key {
        key_fingerprint: fp(key),
        grant_digest: grant_digest.to_owned(),
    }
}

fn refused(result: Result<Option<PublicKey>>) -> String {
    format!("{:#}", result.unwrap_err())
}

#[test]
fn a_key_signed_root_stands_on_the_signers_logged_grant() {
    let node = Node::new();
    let holder = Ed25519SigningKey::from_seed(&[3; 32]);
    let digest = node.grant(&holder, &["*"]);
    node.log(&holder);
    let found = node.judge(&key_root(&holder, &digest), None).unwrap();
    assert_eq!(found, Some(holder.public_key()));
}

#[test]
fn a_key_signed_root_still_stands_after_a_top_up_moves_the_grant() {
    let node = Node::new();
    let holder = Ed25519SigningKey::from_seed(&[3; 32]);
    let at_signing = node.grant(&holder, &["*"]);
    node.log(&holder);
    // A top-up writes a new file and logs it; the root names the first.
    let now = node.grant(&holder, &["*", "ryeos.execute.service.node/extra"]);
    assert_ne!(at_signing, now);
    node.log(&holder);
    let found = node.judge(&key_root(&holder, &at_signing), None).unwrap();
    assert_eq!(found, Some(holder.public_key()));
}

#[test]
fn a_root_naming_a_grant_the_log_does_not_hold_is_refused_typed() {
    let node = Node::new();
    let holder = Ed25519SigningKey::from_seed(&[3; 32]);
    let digest = node.grant(&holder, &["*"]);
    let text = refused(node.judge(&key_root(&holder, &digest), None));
    assert!(text.contains(GRANT_UNRECORDED), "{text}");
    assert!(text.contains("ryeos init"), "{text}");
}

#[test]
fn a_root_whose_current_grant_the_log_does_not_hold_is_refused_typed() {
    let node = Node::new();
    let holder = Ed25519SigningKey::from_seed(&[3; 32]);
    let at_signing = node.grant(&holder, &["*"]);
    node.log(&holder);
    // The file moved without the log: the root's grant is held, the file's is not.
    node.grant(&holder, &["*", "ryeos.execute.service.node/extra"]);
    let text = refused(node.judge(&key_root(&holder, &at_signing), None));
    assert!(text.contains(GRANT_UNRECORDED), "{text}");
}

#[test]
fn a_root_whose_signer_holds_no_grant_now_is_refused_typed_naming_the_fix() {
    let node = Node::new();
    let holder = Ed25519SigningKey::from_seed(&[3; 32]);
    let digest = node.grant(&holder, &["*"]);
    node.log(&holder);
    std::fs::remove_file(node.directory().join(format!("{}.toml", fp(&holder)))).unwrap();
    let text = refused(node.judge(&key_root(&holder, &digest), None));
    assert!(text.contains(SIGNER_UNRECORDED), "{text}");
    assert!(text.contains("re-run `ryeos init`"), "{text}");
}

#[test]
fn a_node_with_no_authority_log_refuses_a_root_typed() {
    let node = Node::new();
    let holder = Ed25519SigningKey::from_seed(&[3; 32]);
    let digest = node.grant(&holder, &["*"]);
    std::fs::remove_dir_all(ryeos_node_runtime::authority_log::authority_log_dir(
        node.path(),
    ))
    .unwrap();
    let text = refused(node.judge(&key_root(&holder, &digest), None));
    assert!(text.contains(GRANT_UNRECORDED), "{text}");
}

#[test]
fn an_authority_log_that_does_not_read_is_a_failure_with_its_cause_not_an_unrecorded_grant() {
    let node = Node::new();
    let holder = Ed25519SigningKey::from_seed(&[3; 32]);
    let digest = node.grant(&holder, &["*"]);
    let log = ryeos_node_runtime::authority_log::authority_log_dir(node.path());
    std::fs::remove_dir_all(&log).unwrap();
    // The log's place is taken by a plain file: there, and not a log.
    std::fs::write(&log, b"not a log").unwrap();
    let text = refused(node.judge(&key_root(&holder, &digest), None));
    assert!(!text.contains(GRANT_UNRECORDED), "{text}");
    assert!(text.contains("read the authority log"), "{text}");
}

/// A rotation of `old` to `new` under `request`, applied as the node applies one.
fn rotate(node: &Node, old: &Ed25519SigningKey, new: &Ed25519SigningKey, request: &SignedRequest) {
    let lock = StateLock::acquire(&default_lock_path(node.path())).unwrap();
    crate::key_rotation::reissue_operator_grant(
        node.path(),
        &lock,
        &node.key,
        &new.public_key(),
        &fp(old),
        &request.digest().unwrap(),
        None,
    )
    .unwrap();
}

fn rotation_root(request: &SignedRequest) -> Authority {
    Authority::NodeUnderRequest {
        request_digest: request.digest().unwrap(),
        proof_digest: None,
    }
}

#[test]
fn a_rotation_root_naming_another_request_than_the_logged_one_is_refused() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    let digest = node.grant(&old, &["*"]);
    node.log(&old);
    let logged = test_request(&node.key, &old, "node.operator.rotate");
    rotate(&node, &old, &new, &logged);
    // The root's request was never the one the log holds, and the old key
    // holds no grant to stand on instead.
    let mut body = test_request(&node.key, &old, "node.limits.set").body;
    body.signer_grant_digest = Some(digest);
    let other = SignedRequest::sign(body, &old).unwrap();
    let text = refused(node.judge(&rotation_root(&other), Some(&other)));
    assert!(text.contains(SIGNER_UNRECORDED), "{text}");
}

/// The old key's root, judged while the rotation of `request` is finishing.
fn resumed(
    node: &Node,
    authority: &Authority,
    request: Option<&SignedRequest>,
    resuming: &str,
) -> Result<Option<PublicKey>> {
    root_signer(
        node.path(),
        &node.key.public_key(),
        authority,
        request,
        None,
        Some(resuming),
        true,
    )
}

#[test]
fn a_key_root_of_a_key_a_logged_rotation_retired_is_judged_by_that_rotation() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    let digest = node.grant(&old, &["*"]);
    node.log(&old);
    let request = test_request(&node.key, &old, "node.operator.rotate");
    let request_digest = request.digest().unwrap();
    rotate(&node, &old, &new, &request);
    let root = key_root(&old, &digest);
    assert_eq!(
        resumed(&node, &root, None, &request_digest).unwrap(),
        Some(old.public_key())
    );
    // Without the resume the node refuses, naming the rotation's rerun.
    let text = refused(node.judge(&root, None));
    assert!(text.contains(SIGNER_UNRECORDED), "{text}");
    assert!(text.contains("operator rotate"), "{text}");
    // Another grant or another request is no rotation of this root.
    for (authority, asked) in [
        (key_root(&old, &"9".repeat(64)), request_digest.clone()),
        (key_root(&old, &digest), "8".repeat(64)),
    ] {
        let text = refused(resumed(&node, &authority, None, &asked));
        assert!(text.contains(SIGNER_UNRECORDED), "{text}");
    }
}

#[test]
fn a_request_root_of_a_key_a_logged_rotation_retired_is_judged_by_that_rotation() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    let digest = node.grant(&old, &["*"]);
    node.log(&old);
    let rotating = test_request(&node.key, &old, "node.operator.rotate");
    let sealing = |grant: &str| {
        let mut body = test_request(&node.key, &old, "node.limits.set").body;
        body.signer_grant_digest = Some(grant.to_owned());
        SignedRequest::sign(body, &old).unwrap()
    };
    let sealed = sealing(&digest);
    rotate(&node, &old, &new, &rotating);
    let rotating_digest = rotating.digest().unwrap();
    assert_eq!(
        resumed(
            &node,
            &rotation_root(&sealed),
            Some(&sealed),
            &rotating_digest
        )
        .unwrap(),
        Some(old.public_key())
    );
    let text = refused(node.judge(&rotation_root(&sealed), Some(&sealed)));
    assert!(text.contains("operator rotate"), "{text}");
    // A request that names another grant than the one the rotation retired.
    let other = sealing(&"9".repeat(64));
    let text = refused(resumed(
        &node,
        &rotation_root(&other),
        Some(&other),
        &rotating_digest,
    ));
    assert!(text.contains(SIGNER_UNRECORDED), "{text}");
}

#[test]
fn a_root_the_node_signed_alone_has_no_key_to_find() {
    let node = Node::new();
    assert_eq!(node.judge(&Authority::Node, None).unwrap(), None);
}

#[test]
fn a_rotation_root_stands_on_the_position_it_records() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    node.grant(&old, &["*"]);
    node.log(&old);
    let request = test_request(&node.key, &old, "node.operator.rotate");
    rotate(&node, &old, &new, &request);
    // The old key has no grant file any more; the root records its key.
    assert!(!node.directory().join(format!("{}.toml", fp(&old))).exists());
    let record = node.record(&request);
    assert_eq!(
        node.judge_rotation(&request, &record).unwrap(),
        Some(old.public_key())
    );
}

#[test]
fn a_rotation_root_whose_recorded_entry_hash_differs_is_refused_typed() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    node.grant(&old, &["*"]);
    node.log(&old);
    let request = test_request(&node.key, &old, "node.operator.rotate");
    rotate(&node, &old, &new, &request);
    let mut record = node.record(&request);
    record.entry_envelope_hash = "0".repeat(64);
    let text = refused(node.judge_rotation(&request, &record));
    assert!(text.contains(ROTATION_UNRECORDED), "{text}");
}

#[test]
fn a_rotation_root_naming_another_grant_digest_or_another_key_is_refused_typed() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    node.grant(&old, &["*"]);
    node.log(&old);
    let request = test_request(&node.key, &old, "node.operator.rotate");
    rotate(&node, &old, &new, &request);
    let mut other_grant = node.record(&request);
    other_grant.issued_grant_digest = "1".repeat(64);
    assert!(refused(node.judge_rotation(&request, &other_grant)).contains(ROTATION_UNRECORDED));
    let mut other_key = node.record(&request);
    other_key.retired_public_key = new.public_key().to_tagged_string();
    assert!(refused(node.judge_rotation(&request, &other_key)).contains(ROTATION_UNRECORDED));
}

#[test]
fn a_rotation_root_whose_record_is_for_another_request_is_refused_typed() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    node.grant(&old, &["*"]);
    node.log(&old);
    let logged = test_request(&node.key, &old, "node.operator.rotate");
    rotate(&node, &old, &new, &logged);
    let record = node.record(&logged);
    // The position holds while its body is held, but it is not the rotation
    // this request authorized.
    let other = test_request(&node.key, &old, "node.limits.set");
    let text = refused(node.judge_rotation(&other, &record));
    assert!(text.contains(ROTATION_UNRECORDED), "{text}");
}

#[test]
fn a_rotation_root_without_a_record_has_no_grant_to_stand_on() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    node.grant(&old, &["*"]);
    node.log(&old);
    let request = test_request(&node.key, &old, "node.operator.rotate");
    rotate(&node, &old, &new, &request);
    let text = refused(node.judge(&rotation_root(&request), Some(&request)));
    assert!(text.contains(SIGNER_UNRECORDED), "{text}");
}

#[test]
fn a_rotation_root_boots_after_the_log_trims_the_rotations_body() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    node.grant(&old, &["*"]);
    node.log(&old);
    let request = test_request(&node.key, &old, "node.operator.rotate");
    rotate(&node, &old, &new, &request);
    let record = node.record(&request);
    // The new key's grant moves on, so the rotation's entry is no longer the
    // newest of a grant in force and retention may drop it.
    node.grant(&new, &["*", "ryeos.execute.service.node/extra"]);
    node.log(&new);
    node.trim(later(5_000), 100, 1 << 40);
    let log = AuthorityLog::open_read(node.path(), &node.key.public_key()).unwrap();
    assert!(
        log.entries()
            .iter()
            .any(|entry| entry.envelope.seq == record.entry_seq && entry.body.is_none()),
        "the rotation's body was trimmed"
    );
    assert_eq!(
        node.judge_rotation(&request, &record).unwrap(),
        Some(old.public_key())
    );
}

#[test]
fn a_rotation_root_boots_after_the_log_trims_the_rotations_envelope_behind_a_checkpoint() {
    let node = Node::new();
    let old = Ed25519SigningKey::from_seed(&[3; 32]);
    let new = Ed25519SigningKey::from_seed(&[4; 32]);
    node.grant(&old, &["*"]);
    node.log(&old);
    let request = test_request(&node.key, &old, "node.operator.rotate");
    rotate(&node, &old, &new, &request);
    let record = node.record(&request);
    // The new key's grant moves on, so the rotation's entry is no longer the
    // newest of a grant in force and retention may drop it.
    node.grant(&new, &["*", "ryeos.execute.service.node/extra"]);
    node.log(&new);
    node.trim(later(5_000), 100, 100);
    let log = AuthorityLog::open_read(node.path(), &node.key.public_key()).unwrap();
    assert!(
        log.entries()
            .iter()
            .all(|entry| entry.envelope.seq != record.entry_seq),
        "the rotation's envelope was trimmed"
    );
    assert_eq!(
        node.judge_rotation(&request, &record).unwrap(),
        Some(old.public_key())
    );
}

#[test]
fn a_key_signed_root_boots_after_a_top_up_and_the_log_trims_the_old_grants_body() {
    let node = Node::new();
    let holder = Ed25519SigningKey::from_seed(&[3; 32]);
    let at_signing = node.grant(&holder, &["*"]);
    node.log(&holder);
    node.grant(&holder, &["*", "ryeos.execute.service.node/extra"]);
    node.log(&holder);
    node.trim(later(5_000), 100, 1 << 40);
    let found = node.judge(&key_root(&holder, &at_signing), None).unwrap();
    assert_eq!(found, Some(holder.public_key()));
    // And past the envelopes too: the checkpoint keeps the grant in force.
    node.trim(later(9_000), 100, 100);
    let found = node.judge(&key_root(&holder, &at_signing), None).unwrap();
    assert_eq!(found, Some(holder.public_key()));
}

/// A time `secs` after every entry the test wrote, whatever its clock.
fn later(secs: u64) -> u64 {
    lillux::time::unix_secs_now() + secs
}
