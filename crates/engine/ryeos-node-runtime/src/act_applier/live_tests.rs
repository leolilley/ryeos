use std::path::PathBuf;

use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Proof, Target};

use super::*;
use crate::act_applier::{Admission, Applier, FileWrite, GRANT_WITHDRAW_KIND};
use crate::authority_log::trim::Retention;
use crate::state_lock::{StateLock, default_lock_path};

const RETENTION: Retention = Retention {
    body_retention_secs: 1_000,
    envelope_retention_secs: 1_000,
    max_bytes: 1 << 30,
};

const SERVICE: &str = "ryeos.execute.service.identity/authorize-key";
const HELD: &str = "ryeos.execute.service.vault/list";
const CALLER_GRANT: &str = ".ryeos/node/auth/authorized_keys/caller.toml";
const ISSUED: &str = ".ryeos/node/auth/authorized_keys/issued.toml";

fn identity(tag: u8) -> PrincipalId {
    format!("pid:v1:{}", format!("{tag:02x}").repeat(32))
        .parse()
        .unwrap()
}

struct Node {
    _dir: tempfile::TempDir,
    root: PathBuf,
    lock: StateLock,
    key: lillux::crypto::Ed25519SigningKey,
}

impl Node {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let lock = StateLock::acquire(&default_lock_path(&root)).unwrap();
        std::fs::create_dir_all(root.join(CALLER_GRANT).parent().unwrap()).unwrap();
        std::fs::write(root.join(CALLER_GRANT), b"the caller's grant").unwrap();
        Self {
            _dir: dir,
            root,
            lock,
            key: lillux::crypto::signing_key_from_seed(&[9; 32]),
        }
    }

    fn applier(&self) -> Applier<'_> {
        Applier {
            authorized_keys_dir: None,
            app_root: &self.root,
            held: &self.lock,
            node_key: &self.key,
            retention: Some(&RETENTION),
            now: 10,
        }
    }

    fn entries(&self) -> usize {
        self.applier().entries().unwrap().len()
    }
}

/// What the caller holds now: `held`, which it may pass on, and a grant
/// ending at `expires_at`.
struct Holds {
    held: Vec<&'static str>,
    expires_at: Option<u64>,
}

impl LiveHoldings for Holds {
    fn read(&self) -> Result<LiveHolding, String> {
        Ok(LiveHolding {
            identity: identity(1),
            holdings: self
                .held
                .iter()
                .map(|capability| Holding {
                    capability: (*capability).to_owned(),
                    scope: ryeos_runtime::grant_check::Scope::Any,
                    resources: None,
                    conditions: Vec::new(),
                    pass_on: true,
                    max_hops: None,
                    hops: 0,
                })
                .collect(),
            expires_at: self.expires_at,
        })
    }
}

fn gate_grant() -> CallerGrant {
    CallerGrant {
        identity: Some(identity(1)),
        entries: vec![GrantEntry::any(SERVICE, EntrySource::Direct)],
    }
}

fn gate_proof(grant: &CallerGrant) -> Proof {
    Authorizer::new()
        .check(
            grant,
            &AuthorizationPolicy::require(SERVICE),
            &Target::reachable(),
        )
        .unwrap()
}

/// The call as its context records it: a fresh signed request whose
/// caller's grant file the gate read as `judged`.
fn call<'a>(
    node: &Node,
    holds: &'a dyn LiveHoldings,
    fresh_act: bool,
    judged: &[u8],
) -> LiveAct<'a> {
    let grant = gate_grant();
    let proof = gate_proof(&grant);
    LiveAct::from_gate(
        grant,
        Some(&proof),
        fresh_act,
        Some("d".repeat(64)),
        Some((
            node.root.join(CALLER_GRANT),
            lillux::cas::sha256_hex(judged),
        )),
        holds,
    )
}

fn issue(scopes: &[&str], expires_at: Option<u64>) -> Act {
    Act {
        kind: GRANT_ISSUE_KIND.to_owned(),
        actor: identity(1),
        subject: Some(identity(2)),
        act: serde_json::json!({
            "service": "identity/authorize-key",
            "scopes": scopes,
            "expires_at": expires_at,
            // A handler's own digest is never the one recorded.
            "request_digest": "not the request",
        }),
        writes: vec![FileWrite::put(
            PathBuf::from(ISSUED),
            b"the issued grant".to_vec(),
            None,
        )],
    }
}

fn refusal_code(result: Result<crate::authority_log::Envelope, ActRefusal>) -> &'static str {
    match result {
        Err(ActRefusal::Refused { code, .. }) => code,
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

fn holds(held: &[&'static str]) -> Holds {
    Holds {
        held: held.to_vec(),
        expires_at: None,
    }
}

#[test]
fn a_live_act_is_logged_with_the_requests_digest_and_its_file_written() {
    let node = Node::new();
    let holds = holds(&[HELD]);
    node.applier()
        .apply(
            Admission::Live(call(&node, &holds, true, b"the caller's grant")),
            issue(&[HELD], Some(20)),
        )
        .unwrap();
    assert_eq!(
        std::fs::read(node.root.join(ISSUED)).unwrap(),
        b"the issued grant"
    );
    let entries = node.applier().entries().unwrap();
    assert_eq!(entries.len(), 1);
    let body = entries[0].body.as_ref().unwrap();
    assert_eq!(entries[0].envelope.kind, GRANT_ISSUE_KIND);
    assert_eq!(body.act["via"], "live");
    assert_eq!(body.act["request_digest"], "d".repeat(64));
    assert_eq!(body.subject, Some(identity(2)));
}

#[test]
fn a_call_that_is_not_a_fresh_act_is_refused_and_nothing_is_written() {
    let node = Node::new();
    let holds = holds(&[HELD]);
    let result = node.applier().apply(
        Admission::Live(call(&node, &holds, false, b"the caller's grant")),
        issue(&[HELD], None),
    );
    assert_eq!(refusal_code(result), "fresh_request_required");
    assert!(!node.root.join(ISSUED).exists());
    assert_eq!(node.entries(), 0);
}

#[test]
fn a_grant_revoked_between_the_gate_and_the_apply_writes_nothing() {
    let node = Node::new();
    let holds = holds(&[HELD]);
    let live = call(&node, &holds, true, b"the caller's grant");
    // The revoke lands after the gate judged the call.
    std::fs::remove_file(node.root.join(CALLER_GRANT)).unwrap();
    let result = node
        .applier()
        .apply(Admission::Live(live), issue(&[HELD], None));
    assert_eq!(refusal_code(result), "capability_missing");
    assert!(!node.root.join(ISSUED).exists());
    assert_eq!(node.entries(), 0);
}

#[test]
fn a_grant_changed_between_the_gate_and_the_apply_writes_nothing() {
    let node = Node::new();
    let holds = holds(&[HELD]);
    let live = call(&node, &holds, true, b"the caller's grant");
    std::fs::write(node.root.join(CALLER_GRANT), b"a narrower grant").unwrap();
    let result = node
        .applier()
        .apply(Admission::Live(live), issue(&[HELD], None));
    assert_eq!(refusal_code(result), "grant_changed_since_gate");
    assert!(!node.root.join(ISSUED).exists());
    assert_eq!(node.entries(), 0);
}

#[test]
fn a_handler_that_skips_the_pass_on_bound_is_caught_by_the_applier() {
    let node = Node::new();
    let holds = holds(&[HELD]);
    let result = node.applier().apply(
        Admission::Live(call(&node, &holds, true, b"the caller's grant")),
        issue(&[HELD, "ryeos.execute.service.vault/set"], None),
    );
    assert_eq!(refusal_code(result), "issuer_not_holding");
    assert!(!node.root.join(ISSUED).exists());
    assert_eq!(node.entries(), 0);
}

#[test]
fn a_grant_may_not_outlive_its_issuers_own() {
    let node = Node::new();
    let holds = Holds {
        held: vec![HELD],
        expires_at: Some(100),
    };
    for expires_at in [Some(101), None] {
        let result = node.applier().apply(
            Admission::Live(call(&node, &holds, true, b"the caller's grant")),
            issue(&[HELD], expires_at),
        );
        assert_eq!(refusal_code(result), "grant_outlives_issuer");
    }
    node.applier()
        .apply(
            Admission::Live(call(&node, &holds, true, b"the caller's grant")),
            issue(&[HELD], Some(100)),
        )
        .unwrap();
    assert_eq!(node.entries(), 1);
}

#[test]
fn a_call_the_gate_required_no_capability_of_admits_no_act() {
    let node = Node::new();
    let holds = holds(&[HELD]);
    let live = LiveAct::from_gate(
        gate_grant(),
        None,
        true,
        Some("d".repeat(64)),
        Some((
            node.root.join(CALLER_GRANT),
            lillux::cas::sha256_hex(b"the caller's grant"),
        )),
        &holds,
    );
    let result = node
        .applier()
        .apply(Admission::Live(live), issue(&[HELD], None));
    assert_eq!(refusal_code(result), "capability_missing");
    assert_eq!(node.entries(), 0);
}

fn issue_at(target: &str) -> Act {
    let mut act = issue(&[HELD], None);
    act.writes = vec![FileWrite::put(
        PathBuf::from(target),
        b"the issued grant".to_vec(),
        None,
    )];
    act
}

#[test]
fn live_acts_at_once_take_one_log_position_each_and_the_log_verifies() {
    let node = Node::new();
    let holds = holds(&[HELD]);
    std::thread::scope(|scope| {
        for n in 0..8 {
            let node = &node;
            let holds = &holds;
            scope.spawn(move || {
                node.applier()
                    .apply(
                        Admission::Live(call(node, holds, true, b"the caller's grant")),
                        issue_at(&format!(".ryeos/node/auth/authorized_keys/issued-{n}.toml")),
                    )
                    .unwrap();
            });
        }
    });
    // The log opens again, its chain verified, with one entry per act.
    let seqs: Vec<u64> = node
        .applier()
        .entries()
        .unwrap()
        .iter()
        .map(|entry| entry.envelope.seq)
        .collect();
    assert_eq!(seqs, (1..=8).collect::<Vec<u64>>());
}

/// What the caller holds, read while a revoke of the caller is started on
/// another thread: the revoke must wait for the act it would race.
struct RevokeWhileJudged<'a> {
    start: std::sync::mpsc::Sender<()>,
    revoked: &'a std::sync::atomic::AtomicBool,
    raced: &'a std::sync::atomic::AtomicBool,
}

impl LiveHoldings for RevokeWhileJudged<'_> {
    fn read(&self) -> Result<LiveHolding, String> {
        self.start.send(()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        if self.revoked.load(std::sync::atomic::Ordering::SeqCst) {
            self.raced.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        holds(&[HELD]).read()
    }
}

#[test]
fn a_revoke_started_while_an_act_is_judged_lands_after_its_write() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let node = Node::new();
    let revoked = AtomicBool::new(false);
    let raced = AtomicBool::new(false);
    let (start, started) = std::sync::mpsc::channel();
    let reader = RevokeWhileJudged {
        start,
        revoked: &revoked,
        raced: &raced,
    };
    std::thread::scope(|scope| {
        let node = &node;
        let revoked = &revoked;
        scope.spawn(move || {
            started.recv().unwrap();
            node.applier()
                .apply(
                    Admission::Gated,
                    Act {
                        kind: GRANT_WITHDRAW_KIND.to_owned(),
                        actor: identity(9),
                        subject: Some(identity(1)),
                        act: serde_json::json!({ "revoked": "caller" }),
                        writes: vec![FileWrite::remove(
                            PathBuf::from(CALLER_GRANT),
                            lillux::cas::sha256_hex(b"the caller's grant"),
                        )],
                    },
                )
                .unwrap();
            revoked.store(true, Ordering::SeqCst);
        });
        node.applier()
            .apply(
                Admission::Live(call(node, &reader, true, b"the caller's grant")),
                issue(&[HELD], None),
            )
            .unwrap();
    });
    assert!(
        !raced.load(Ordering::SeqCst),
        "the revoke ran while the act was judged"
    );
    let kinds: Vec<String> = node
        .applier()
        .entries()
        .unwrap()
        .iter()
        .map(|entry| entry.envelope.kind.clone())
        .collect();
    assert_eq!(kinds, [GRANT_ISSUE_KIND, GRANT_WITHDRAW_KIND]);
}
