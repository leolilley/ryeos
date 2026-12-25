use std::collections::{BTreeMap, BTreeSet};

use lillux::crypto::{Ed25519SigningKey, PublicKey};
use serde_json::{Value, json};

use super::*;
use crate::init::update_proof::{PREPARED_SCHEMA, PreparedAttestationBody, sign_prepared};
use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody};

fn key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[seed; 32])
}

fn fingerprint(key: &Ed25519SigningKey) -> String {
    ryeos_engine::trust::compute_fingerprint(&key.public_key())
}

fn hex(seed: char) -> String {
    seed.to_string().repeat(64)
}

struct Keys {
    node: Ed25519SigningKey,
    operator: Ed25519SigningKey,
}

fn keys() -> Keys {
    Keys {
        node: key(1),
        operator: key(2),
    }
}

impl Keys {
    fn operator_key(&self) -> impl Fn(&str) -> Result<PublicKey> + '_ {
        move |wanted: &str| {
            if wanted == fingerprint(&self.operator) {
                Ok(self.operator.public_key())
            } else {
                anyhow::bail!("{wanted} is not this node's operator")
            }
        }
    }
}

fn registrations(pairs: &[(&str, char)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, digit)| ((*name).to_owned(), hex(*digit)))
        .collect()
}

fn canonical(body: &Value) -> Vec<u8> {
    lillux::canonical_json(body).unwrap().into_bytes()
}

fn encode(document: &Value) -> Vec<u8> {
    serde_json::to_vec_pretty(document).unwrap()
}

fn body(
    regs: &BTreeMap<String, String>,
    previous: Option<&str>,
    authority: Value,
    policy: &str,
) -> Value {
    json!({
        "schema": "ryeos/init-completion/v6",
        "operator_fingerprint": fingerprint(&key(2)),
        "policy_generation_digest": policy,
        "registration_digests": regs,
        "authority": authority,
        "previous_completion_digest": previous,
    })
}

fn root(k: &Keys, regs: &BTreeMap<String, String>) -> Link {
    let body = body(
        regs,
        None,
        json!({
            "signed_by": "key",
            "key_fingerprint": fingerprint(&key(2)),
            "grant_digest": hex('g'),
        }),
        &hex('p'),
    );
    let signature = encode_signature(&k.operator, &canonical(&body));
    let node_seal = encode_signature(&k.node, &canonical(&body));
    Link::parse(encode(
        &json!({ "body": body, "signature": signature, "node_seal": node_seal }),
    ))
    .unwrap()
}

/// `root` as a key signs it, with no seal from the node that installs it.
fn unsealed_root(k: &Keys, regs: &BTreeMap<String, String>) -> Link {
    let sealed = root(k, regs);
    let mut document: Value = serde_json::from_slice(&sealed.bytes).unwrap();
    document.as_object_mut().unwrap().remove("node_seal");
    Link::parse(encode(&document)).unwrap()
}

fn encode_signature(key: &Ed25519SigningKey, bytes: &[u8]) -> String {
    crate::offline_operation::contract::encode_signature(&key.sign(bytes))
}

/// What a test varies in a successor.
struct Shape {
    mode: &'static str,
    judged_against: Option<String>,
    expected_set: Option<String>,
    policy: String,
    operator: Option<Ed25519SigningKey>,
    authority_alone: bool,
    previous: Option<String>,
    selection: Option<String>,
}

impl Shape {
    fn good() -> Self {
        Self {
            mode: "live",
            judged_against: None,
            expected_set: None,
            policy: hex('p'),
            operator: None,
            authority_alone: false,
            previous: None,
            selection: None,
        }
    }
}

fn successor(
    k: &Keys,
    pred: &Link,
    regs: &BTreeMap<String, String>,
    named: &str,
    shape: Shape,
) -> Link {
    let names: BTreeSet<String> = regs.keys().cloned().collect();
    let staged = hex('s');
    let expected = shape
        .expected_set
        .unwrap_or_else(|| bundle_set_after(&names, named, &staged).unwrap());
    let signer = shape.operator.as_ref().unwrap_or(&k.operator);
    let mut precondition = BTreeMap::new();
    precondition.insert(
        FACT_INIT_COMPLETION.to_owned(),
        shape.judged_against.unwrap_or_else(|| pred.digest.clone()),
    );
    precondition.insert("ledger_head".to_owned(), hex('l'));
    let request = SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: fingerprint(&k.node),
            signer_fingerprint: fingerprint(signer),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: SUCCESSOR_OPERATION.to_owned(),
            arguments: json!({
                "mode": shape.mode,
                "name": named,
                "staged_digest": staged,
                "replace": true,
                "expected_bundle_set": expected,
            }),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition,
            issued_at: "2026-12-04T00:00:00Z".to_owned(),
            not_after: "2026-12-04T01:00:00Z".to_owned(),
        },
        signer,
    )
    .unwrap();
    let previous = shape.previous.unwrap_or_else(|| tagged(&pred.digest));
    let authority = if shape.authority_alone {
        json!({ "signed_by": "node" })
    } else {
        json!({ "signed_by": "node_under_request", "request_digest": request.digest().unwrap() })
    };
    let mut body = body(regs, Some(&previous), authority, &shape.policy);
    if let Some(selection) = &shape.selection {
        body["active_selection_digest"] = json!(selection);
    }
    let signature = encode_signature(&k.node, &canonical(&body));
    let document = if shape.authority_alone {
        json!({ "body": body, "signature": signature })
    } else {
        json!({ "body": body, "request": request, "signature": signature })
    };
    Link::parse(encode(&document)).unwrap()
}

fn verifier<'a>(
    k: &'a Keys,
    node: &'a PublicKey,
    operator: &'a dyn Fn(&str) -> Result<PublicKey>,
) -> Verifier<'a> {
    let _ = k;
    Verifier {
        node_key: node,
        operator_key: operator,
        root_operations: &["node.policy-apply"],
        position: &position_holds,
    }
}

fn position_holds(_: &GrantPosition, _: &str) -> std::result::Result<(), PositionRefusal> {
    Ok(())
}

fn code(result: std::result::Result<BundleApplyStagedArguments, ChainRefusal>) -> &'static str {
    result.expect_err("the successor is refused").code()
}

fn unspent(_: &str) -> Result<bool> {
    Ok(false)
}

#[test]
fn a_successor_that_chains_adds_one_bundle_and_names_its_request_is_accepted() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a'), ("docs", 'b')]));
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let next = successor(&k, &pred, &after, "docs", Shape::good());
    let node = k.node.public_key();
    let operator = k.operator_key();
    let accepted =
        check_successor(&pred, &next, &verifier(&k, &node, &operator), &unspent).unwrap();
    assert_eq!(accepted.name, "docs");
    assert_eq!(accepted.mode, ApplyMode::Live);
}

#[test]
fn a_successor_not_chaining_to_the_pinned_digest_is_stale() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    let other = root(&k, &registrations(&[("core", 'x')]));
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let next = successor(&k, &other, &after, "docs", Shape::good());
    let node = k.node.public_key();
    let operator = k.operator_key();
    assert_eq!(
        code(check_successor(
            &pred,
            &next,
            &verifier(&k, &node, &operator),
            &unspent
        )),
        "completion_successor_stale"
    );
}

#[test]
fn a_successor_that_changes_or_removes_a_predecessor_registration_is_refused() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a'), ("docs", 'b')]));
    let node = k.node.public_key();
    let operator = k.operator_key();
    let verifier = verifier(&k, &node, &operator);

    let changed = registrations(&[("core", 'z'), ("docs", 'c')]);
    let next = successor(&k, &pred, &changed, "docs", Shape::good());
    assert_eq!(
        code(check_successor(&pred, &next, &verifier, &unspent)),
        "completion_successor_unnamed_bundle"
    );

    let removed = registrations(&[("docs", 'c')]);
    let next = successor(&k, &pred, &removed, "docs", Shape::good());
    assert_eq!(
        code(check_successor(&pred, &next, &verifier, &unspent)),
        "completion_successor_registration_removed"
    );

    let unchanged = registrations(&[("core", 'a'), ("docs", 'b')]);
    let next = successor(&k, &pred, &unchanged, "docs", Shape::good());
    assert_eq!(
        code(check_successor(&pred, &next, &verifier, &unspent)),
        "completion_successor_no_change"
    );
}

#[test]
fn a_successor_with_no_request_or_an_unverified_one_is_refused() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let node = k.node.public_key();
    let operator = k.operator_key();
    let verifier = verifier(&k, &node, &operator);

    let alone = Shape {
        authority_alone: true,
        ..Shape::good()
    };
    let next = successor(&k, &pred, &after, "docs", alone);
    assert_eq!(
        code(check_successor(&pred, &next, &verifier, &unspent)),
        "completion_successor_request_missing"
    );

    // A request signed by a key that is not this node's operator.
    let stranger = Shape {
        operator: Some(key(9)),
        ..Shape::good()
    };
    let next = successor(&k, &pred, &after, "docs", stranger);
    assert_eq!(
        code(check_successor(&pred, &next, &verifier, &unspent)),
        "completion_successor_request_invalid"
    );
}

#[test]
fn a_next_start_request_cannot_authorize_a_successor() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let shape = Shape {
        mode: "next_start",
        ..Shape::good()
    };
    let next = successor(&k, &pred, &after, "docs", shape);
    let node = k.node.public_key();
    let operator = k.operator_key();
    assert_eq!(
        code(check_successor(
            &pred,
            &next,
            &verifier(&k, &node, &operator),
            &unspent
        )),
        "completion_successor_mode"
    );
}

#[test]
fn a_request_judged_against_a_superseded_completion_is_refused() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let shape = Shape {
        judged_against: Some(hex('f')),
        ..Shape::good()
    };
    let next = successor(&k, &pred, &after, "docs", shape);
    let node = k.node.public_key();
    let operator = k.operator_key();
    assert_eq!(
        code(check_successor(
            &pred,
            &next,
            &verifier(&k, &node, &operator),
            &unspent
        )),
        "completion_successor_judged_against"
    );
}

#[test]
fn a_request_with_a_receipt_is_consumed_and_cannot_replay() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let next = successor(&k, &pred, &after, "docs", Shape::good());
    let node = k.node.public_key();
    let operator = k.operator_key();
    let spent = |_: &str| -> Result<bool> { Ok(true) };
    assert_eq!(
        code(check_successor(
            &pred,
            &next,
            &verifier(&k, &node, &operator),
            &spent
        )),
        "completion_successor_consumed"
    );
}

#[test]
fn a_successor_whose_set_is_not_the_one_the_request_expects_is_refused() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let shape = Shape {
        expected_set: Some(hex('e')),
        ..Shape::good()
    };
    let next = successor(&k, &pred, &after, "docs", shape);
    let node = k.node.public_key();
    let operator = k.operator_key();
    assert_eq!(
        code(check_successor(
            &pred,
            &next,
            &verifier(&k, &node, &operator),
            &unspent
        )),
        "completion_successor_set_mismatch"
    );
}

#[test]
fn a_successor_that_also_changes_policy_or_identity_is_refused() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let shape = Shape {
        policy: hex('q'),
        ..Shape::good()
    };
    let next = successor(&k, &pred, &after, "docs", shape);
    let node = k.node.public_key();
    let operator = k.operator_key();
    assert_eq!(
        code(check_successor(
            &pred,
            &next,
            &verifier(&k, &node, &operator),
            &unspent
        )),
        "completion_successor_changed_field"
    );
}

#[test]
fn a_root_cannot_stand_as_a_successor() {
    let k = keys();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    let other_root = root(&k, &registrations(&[("core", 'b')]));
    let node = k.node.public_key();
    let operator = k.operator_key();
    assert_eq!(
        code(check_successor(
            &pred,
            &other_root,
            &verifier(&k, &node, &operator),
            &unspent
        )),
        "completion_chain_foreign_root"
    );
}

struct Disk {
    directory: tempfile::TempDir,
}

impl Disk {
    fn new() -> Self {
        Self {
            directory: tempfile::tempdir().unwrap(),
        }
    }

    fn onboarding(&self) -> &Path {
        self.directory.path()
    }

    fn head(&self) -> PathBuf {
        self.directory.path().join("init-completion.json")
    }

    fn publish_root(&self, root: &Link) {
        std::fs::write(self.head(), &root.bytes).unwrap();
    }

    fn head_bytes(&self) -> Vec<u8> {
        std::fs::read(self.head()).unwrap()
    }
}

fn receipt_for(successor: &Link) -> Box<dyn Fn(&str) -> Result<Receipt>> {
    let named = successor.digest.clone();
    Box::new(move |_| Ok(Receipt::Names(named.clone())))
}

#[test]
fn a_written_chain_reads_back_from_its_root_to_its_head() {
    let k = keys();
    let disk = Disk::new();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    disk.publish_root(&pred);
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let next = successor(&k, &pred, &after, "docs", Shape::good());
    write_successor(disk.onboarding(), &disk.head(), &pred, &next).unwrap();
    assert_eq!(disk.head_bytes(), next.bytes);

    let node = k.node.public_key();
    let operator = k.operator_key();
    let chain = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
        &receipt_for(&next),
    )
    .unwrap();
    assert_eq!(chain.links.len(), 2);
    assert_eq!(chain.head().digest, next.digest);
    assert!(chain.unpublished.is_empty());

    // A second successor naming the same predecessor is a fork: the head has
    // moved, so the write refuses and nothing changes.
    let fork = successor(
        &k,
        &pred,
        &registrations(&[("core", 'a'), ("blog", 'd')]),
        "blog",
        Shape::good(),
    );
    let error = write_successor(disk.onboarding(), &disk.head(), &pred, &fork).unwrap_err();
    assert_eq!(
        error.downcast_ref::<ChainRefusal>().unwrap().code(),
        "completion_successor_forked"
    );
    assert_eq!(disk.head_bytes(), next.bytes);
}

#[test]
fn a_chain_whose_key_signed_root_carries_no_node_seal_is_refused() {
    let k = keys();
    let disk = Disk::new();
    let pred = unsealed_root(&k, &registrations(&[("core", 'a')]));
    disk.publish_root(&pred);
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let next = successor(&k, &pred, &after, "docs", Shape::good());
    write_successor(disk.onboarding(), &disk.head(), &pred, &next).unwrap();

    let node = k.node.public_key();
    let operator = k.operator_key();
    let refused = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
        &receipt_for(&next),
    )
    .unwrap_err();
    assert_eq!(refused.code, "completion_chain_broken");
    assert!(
        refused.detail.contains("init_completion_unsealed"),
        "{}",
        refused.detail
    );
}

#[test]
fn boot_refuses_a_broken_chain_and_names_why() {
    let k = keys();
    let disk = Disk::new();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    disk.publish_root(&pred);
    let after = registrations(&[("core", 'a'), ("docs", 'c')]);
    let next = successor(&k, &pred, &after, "docs", Shape::good());
    write_successor(disk.onboarding(), &disk.head(), &pred, &next).unwrap();
    let node = k.node.public_key();
    let operator = k.operator_key();
    let verifier = verifier(&k, &node, &operator);
    let read = |ledger: &dyn Fn(&str) -> Result<Receipt>| {
        read_chain(disk.onboarding(), &disk.head_bytes(), &verifier, ledger)
            .err()
            .map(|refusal| refusal.code())
    };

    // The ledger holds no receipt for the link's request.
    assert_eq!(
        read(&|_| Ok(Receipt::Absent)),
        Some("completion_chain_broken")
    );
    // Retention dropped older receipts: the embedded request still verifies.
    assert_eq!(read(&|_| Ok(Receipt::Dropped)), None);
    // The receipt names another successor than the link.
    assert_eq!(
        read(&|_| Ok(Receipt::Names(hex('9')))),
        Some("completion_chain_broken")
    );

    // A head that is not a link of the chain.
    let other = successor(
        &k,
        &pred,
        &registrations(&[("core", 'a'), ("blog", 'd')]),
        "blog",
        Shape::good(),
    );
    let error = read_chain(
        disk.onboarding(),
        &other.bytes,
        &verifier,
        &receipt_for(&other),
    )
    .unwrap_err();
    assert_eq!(error.code(), "completion_chain_head_mismatch");

    // A link file whose name does not carry its digest.
    let directory = disk.onboarding().join(CHAIN_DIRECTORY);
    let victim = directory.join(link_file_name(1, &next.digest));
    std::fs::rename(&victim, directory.join(link_file_name(1, &hex('0')))).unwrap();
    assert_eq!(
        read(&receipt_for(&next)),
        Some("completion_chain_link_name")
    );
}

#[test]
fn a_chain_that_does_not_begin_at_a_root_is_refused() {
    let k = keys();
    let disk = Disk::new();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    let mid = successor(
        &k,
        &pred,
        &registrations(&[("core", 'a'), ("docs", 'c')]),
        "docs",
        Shape::good(),
    );
    let tip = successor(
        &k,
        &mid,
        &registrations(&[("core", 'a'), ("docs", 'd')]),
        "docs",
        Shape::good(),
    );
    // Only the middle and the tip are on disk: the chain starts at a link
    // that names a predecessor.
    let directory = disk.onboarding().join(CHAIN_DIRECTORY);
    std::fs::create_dir_all(&directory).unwrap();
    for (sequence, link) in [(0, &mid), (1, &tip)] {
        std::fs::write(
            directory.join(link_file_name(sequence, &link.digest)),
            &link.bytes,
        )
        .unwrap();
    }
    std::fs::write(disk.head(), &tip.bytes).unwrap();
    let node = k.node.public_key();
    let operator = k.operator_key();
    let error = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
        &|_| Ok(Receipt::Dropped),
    )
    .unwrap_err();
    assert_eq!(error.code(), "completion_chain_foreign_root");
}

#[test]
fn a_link_written_after_the_head_is_an_unpublished_tail() {
    let k = keys();
    let disk = Disk::new();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    disk.publish_root(&pred);
    let first = successor(
        &k,
        &pred,
        &registrations(&[("core", 'a'), ("docs", 'c')]),
        "docs",
        Shape::good(),
    );
    write_successor(disk.onboarding(), &disk.head(), &pred, &first).unwrap();
    // A crash after the second link file and before the head record.
    let second = successor(
        &k,
        &first,
        &registrations(&[("core", 'a'), ("docs", 'd')]),
        "docs",
        Shape::good(),
    );
    let directory = disk.onboarding().join(CHAIN_DIRECTORY);
    std::fs::write(
        directory.join(link_file_name(2, &second.digest)),
        &second.bytes,
    )
    .unwrap();

    let node = k.node.public_key();
    let operator = k.operator_key();
    let chain = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
        &|_| Ok(Receipt::Dropped),
    )
    .unwrap();
    assert_eq!(chain.head().digest, first.digest);
    assert_eq!(chain.unpublished, vec![second.digest.clone()]);
    set_aside_unpublished(disk.onboarding(), &chain).unwrap();
    assert!(
        disk.onboarding()
            .join(UNPUBLISHED_DIRECTORY)
            .join(link_file_name(2, &second.digest))
            .is_file()
    );
    assert!(!directory.join(link_file_name(2, &second.digest)).exists());

    // The next boot reads the same chain with nothing left to set aside.
    let again = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
        &|_| Ok(Receipt::Dropped),
    )
    .unwrap();
    assert_eq!(again.head().digest, first.digest);
    assert!(again.unpublished.is_empty());

    // A successor written after the set-aside takes the next sequence and
    // reads back contiguous, with the stray not in the way.
    let third = successor(
        &k,
        &first,
        &registrations(&[("core", 'a'), ("docs", 'e')]),
        "docs",
        Shape::good(),
    );
    write_successor(disk.onboarding(), &disk.head(), &first, &third).unwrap();
    assert!(directory.join(link_file_name(2, &third.digest)).is_file());
    let after = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
        &|request: &str| {
            let named = [&first, &third]
                .into_iter()
                .find(|link| link.request.as_ref().unwrap().digest().unwrap() == request)
                .map(|link| link.digest.clone())
                .unwrap_or_default();
            Ok(Receipt::Names(named))
        },
    )
    .unwrap();
    assert_eq!(after.links.len(), 3);
    assert_eq!(after.head().digest, third.digest);
}

#[test]
fn a_new_root_ends_the_chain_and_a_leftover_chain_never_stands_for_it() {
    let k = keys();
    let disk = Disk::new();
    let pred = root(&k, &registrations(&[("core", 'a')]));
    disk.publish_root(&pred);
    let first = successor(
        &k,
        &pred,
        &registrations(&[("core", 'a'), ("docs", 'c')]),
        "docs",
        Shape::good(),
    );
    write_successor(disk.onboarding(), &disk.head(), &pred, &first).unwrap();

    // A restart-class install writes a new root; the earlier links move aside
    // under the digest of that chain's last link.
    end_chain(disk.onboarding()).unwrap();
    assert!(!disk.onboarding().join(CHAIN_DIRECTORY).exists());
    assert!(
        disk.onboarding()
            .join(ENDED_DIRECTORY)
            .join(format!("ended-{}", first.digest))
            .is_dir()
    );
    let fresh = root(&k, &registrations(&[("core", 'a'), ("docs", 'c')]));
    disk.publish_root(&fresh);
    let node = k.node.public_key();
    let operator = k.operator_key();
    let chain = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
        &|_| Ok(Receipt::Absent),
    )
    .unwrap();
    assert_eq!(chain.links.len(), 1);

    // The old successor as the head of the new root's node is refused: its
    // chain directory is gone, so it has no root to stand on.
    std::fs::write(disk.head(), &first.bytes).unwrap();
    let error = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
        &|_| Ok(Receipt::Dropped),
    )
    .unwrap_err();
    assert_eq!(error.code(), "completion_chain_broken");
}

#[test]
fn a_tagged_digest_reads_back_to_its_hex_in_one_place() {
    assert_eq!(untagged(&tagged(&hex('a'))), Some(hex('a').as_str()));
    assert_eq!(untagged(&hex('a')), None);
    assert_eq!(untagged("sha256:abc"), None);
}

/// What a test varies in an update successor.
struct Update {
    drop_proof: bool,
    drop_selection: bool,
    drop_digest: bool,
    wrong_digest: bool,
    node_signer: Option<Ed25519SigningKey>,
    prepared_set: Option<String>,
    registrations_in_proof: Option<BTreeMap<String, String>>,
}

impl Update {
    fn good() -> Self {
        Self {
            drop_proof: false,
            drop_selection: false,
            drop_digest: false,
            wrong_digest: false,
            node_signer: None,
            prepared_set: None,
            registrations_in_proof: None,
        }
    }
}

/// A successor a `node.bundle-set.update` request stands behind: signed under
/// a request a person (not the operator) signed, carrying its own proof.
fn update_successor(
    k: &Keys,
    pred: &Link,
    regs: &BTreeMap<String, String>,
    person: &Ed25519SigningKey,
    shape: Update,
) -> Link {
    let mut precondition = BTreeMap::new();
    precondition.insert(FACT_INIT_COMPLETION.to_owned(), pred.digest.clone());
    precondition.insert("ledger_head".to_owned(), hex('l'));
    let request = SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: fingerprint(&k.node),
            signer_fingerprint: fingerprint(person),
            signer_grant_digest: Some(hex('g')),
            signer_origin_site_id: None,
            operation: applied_update::UPDATE_OPERATION.to_owned(),
            arguments: json!({ "expected_bundle_set": hex('e') }),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition,
            issued_at: "2026-12-24T00:00:00Z".to_owned(),
            not_after: "2026-12-24T01:00:00Z".to_owned(),
        },
        person,
    )
    .unwrap();
    let prepared = sign_prepared(
        &k.node,
        PreparedAttestationBody {
            schema: PREPARED_SCHEMA.to_owned(),
            node_fingerprint: fingerprint(&k.node),
            request_digest: request.digest().unwrap(),
            expected_bundle_set: shape.prepared_set.clone().unwrap_or_else(|| hex('e')),
            registration_digests: shape
                .registrations_in_proof
                .clone()
                .unwrap_or_else(|| regs.clone()),
        },
    )
    .unwrap();
    let proof = UpdateProof {
        signer_public_key: person.public_key().to_tagged_string(),
        grant_position: GrantPosition {
            seq: 3,
            envelope_hash: hex('h'),
        },
        prepared,
    };
    let proof_digest = if shape.wrong_digest {
        hex('d')
    } else {
        proof.digest().unwrap()
    };
    let authority = Authority::NodeUnderRequest {
        request_digest: request.digest().unwrap(),
        proof_digest: (!shape.drop_digest).then_some(proof_digest),
    };
    let body = body(
        regs,
        Some(&tagged(&pred.digest)),
        serde_json::to_value(&authority).unwrap(),
        &hex('p'),
    );
    let mut body = body;
    if !shape.drop_selection {
        body["active_selection_digest"] = json!(hex('f'));
    }
    let signer = shape.node_signer.as_ref().unwrap_or(&k.node);
    let signature = encode_signature(signer, &canonical(&body));
    let mut document = json!({ "body": body, "request": request, "signature": signature });
    if !shape.drop_proof {
        document["update_proof"] = serde_json::to_value(&proof).unwrap();
    }
    Link::parse(encode(&document)).unwrap()
}

fn judged_with(
    k: &Keys,
    pred: &Link,
    link: &Link,
    position: &dyn Fn(&GrantPosition, &str) -> std::result::Result<(), PositionRefusal>,
) -> std::result::Result<(), ChainRefusal> {
    let operator = k.operator_key();
    let node = k.node.public_key();
    judge_link(
        pred,
        link,
        &Verifier {
            node_key: &node,
            operator_key: &operator,
            root_operations: &["node.policy-apply"],
            position,
        },
    )
}

fn update_case() -> (Keys, Link, BTreeMap<String, String>, Ed25519SigningKey) {
    let k = keys();
    let regs = registrations(&[("core", 'a'), ("extra", 'b')]);
    let pred = root(&k, &regs);
    let mut next = regs.clone();
    next.insert("extra".into(), hex('c'));
    (k, pred, next, key(9))
}

#[test]
fn an_update_successor_with_its_own_proof_is_accepted_without_any_ledger() {
    let (k, pred, regs, person) = update_case();
    let link = update_successor(&k, &pred, &regs, &person, Update::good());
    judged_with(&k, &pred, &link, &|at, grant| {
        assert_eq!((at.seq, grant), (3, hex('g').as_str()));
        Ok(())
    })
    .unwrap();
}

#[test]
fn the_typed_refusals_for_the_proof_and_its_digest() {
    let (k, pred, regs, person) = update_case();
    let code_of = |shape: Update| {
        let link = update_successor(&k, &pred, &regs, &person, shape);
        judged_with(&k, &pred, &link, &position_holds)
            .unwrap_err()
            .code()
    };
    for shape in [
        Update {
            drop_proof: true,
            drop_digest: true,
            ..Update::good()
        },
        Update {
            drop_digest: true,
            ..Update::good()
        },
        Update {
            drop_proof: true,
            ..Update::good()
        },
    ] {
        assert_eq!(code_of(shape), "completion_successor_proof_missing");
    }
    assert_eq!(
        code_of(Update {
            wrong_digest: true,
            ..Update::good()
        }),
        "completion_successor_proof_digest"
    );
    assert_eq!(
        code_of(Update {
            node_signer: Some(key(7)),
            ..Update::good()
        }),
        "completion_successor_request_invalid"
    );
    assert_eq!(
        code_of(Update {
            prepared_set: Some(hex('z')),
            ..Update::good()
        }),
        "completion_successor_set_mismatch"
    );
    assert_eq!(
        code_of(Update {
            registrations_in_proof: Some(registrations(&[("core", 'a')])),
            ..Update::good()
        }),
        "completion_successor_set_mismatch"
    );
}

#[test]
fn a_grant_position_the_log_refuses_stops_the_successor() {
    let (k, pred, regs, person) = update_case();
    let link = update_successor(&k, &pred, &regs, &person, Update::good());
    let refused =
        judged_with(&k, &pred, &link, &|_, _| Err(PositionRefusal::PastHead)).unwrap_err();
    assert_eq!(refused.code(), "completion_successor_grant_unrecorded");
}

#[test]
fn a_root_or_an_apply_staged_link_carrying_either_proof_field_is_refused_never_ignored() {
    let k = keys();
    let regs = registrations(&[("core", 'a')]);
    let pred = root(&k, &regs);
    let mut next = regs.clone();
    next.insert("core".into(), hex('c'));
    let mut staged = successor(&k, &pred, &next, "core", Shape::good());
    if let Authority::NodeUnderRequest { proof_digest, .. } = &mut staged.authority {
        *proof_digest = Some(hex('d'));
    }
    let refused = judged_with(&k, &pred, &staged, &position_holds).unwrap_err();
    assert_eq!(refused.code(), "completion_successor_proof_unexpected");
    let (_, _, _, person) = update_case();
    let donor = update_successor(&k, &pred, &next, &person, Update::good());
    let mut with_proof = successor(&k, &pred, &next, "core", Shape::good());
    with_proof.update_proof = donor.update_proof.clone();
    let refused = judged_with(&k, &pred, &with_proof, &position_holds).unwrap_err();
    assert_eq!(refused.code(), "completion_successor_proof_unexpected");
    let mut bad_root = root(&k, &regs);
    bad_root.update_proof = donor.update_proof.clone();
    assert_eq!(
        refuse_proof_fields(&bad_root).unwrap_err().code(),
        "completion_successor_proof_unexpected"
    );
}

#[test]
fn an_operation_off_the_list_cannot_authorize_a_successor_and_the_list_is_one() {
    let k = keys();
    let regs = registrations(&[("core", 'a')]);
    let pred = root(&k, &regs);
    let mut next = regs.clone();
    next.insert("core".into(), hex('c'));
    let staged = successor(&k, &pred, &next, "core", Shape::good());
    let request = staged.request.clone().unwrap();
    let mut other_body = request.body.clone();
    other_body.operation = "node.bundle.replace".to_owned();
    let other = SignedRequest::sign(other_body, &k.operator).unwrap();
    let body = body(
        &next,
        Some(&tagged(&pred.digest)),
        json!({ "signed_by": "node_under_request", "request_digest": other.digest().unwrap() }),
        &hex('p'),
    );
    let signature = encode_signature(&k.node, &canonical(&body));
    let link = Link::parse(encode(
        &json!({ "body": body, "request": other, "signature": signature }),
    ))
    .unwrap();
    let refused = judged_with(&k, &pred, &link, &position_holds).unwrap_err();
    assert_eq!(refused.code(), "completion_successor_request_invalid");
    let operations: Vec<&str> = SUCCESSORS.iter().map(|entry| entry.operation).collect();
    assert_eq!(
        operations,
        [SUCCESSOR_OPERATION, applied_update::UPDATE_OPERATION]
    );
}

#[test]
fn golden_bytes_of_a_root_and_an_apply_staged_link_are_unchanged_with_the_new_fields_absent() {
    let k = keys();
    let regs = registrations(&[("core", 'a')]);
    let root = root(&k, &regs);
    let next = registrations(&[("core", 'a'), ("extra", 'b')]);
    let link = successor(&k, &root, &next, "extra", Shape::good());
    // These digests were taken with the fields absent. A change in how either
    // document is written, in particular a `null` for `update_proof` or
    // `proof_digest`, changes them and fails here.
    assert_eq!(
        (root.digest.as_str(), link.digest.as_str()),
        (GOLDEN_ROOT, GOLDEN_APPLY_STAGED)
    );
}

// Retaken when a key-signed document began to name its authority by the key
// that signed it. The change moved both digests: the authority is written as
// `signed_by: key` (the old `operator` form is refused), it carries the key's
// fingerprint and the digest of the grant that was judged for it, and a
// key-signed root also carries the node's seal. The apply-staged link carries
// none of these: the node signs it, it is not `signed_by: key`, and its digest
// moved only through the root's digest it names. With the update fields absent
// the documents have been the same since.
const GOLDEN_ROOT: &str = "3d7231972e79c77dd78c44fc58a4b8b5a5f4cea20bdc0f3d183a38e7996c67e5";
const GOLDEN_APPLY_STAGED: &str =
    "07ba765c176adae2067b6d4293e7aae0c0d3d5c519c2382339edf650c0ecf74f";

mod pin;
mod publish;
