//! The source reads grant files and roles at each request: a role widened
//! between two requests gives the next one the new answer, and a node that
//! cannot resolve keys fails to read rather than judging an issuer empty.

use std::cell::RefCell;

use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;

use super::*;
use crate::identity::{GrantTerms, Issuance, WildcardPolicy};
use crate::issuer_chain::{IssuerRefusal, judge_grant};

const READ: &str = "ryeos.execute.service.vault/list";

const NARROW: &str = "capabilities:\n  - name: ryeos.execute.service.health/status\n    scope: any\n    pass_on: true\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";
const WIDE: &str = "capabilities:\n  - name: ryeos.execute.service.health/status\n    scope: any\n    pass_on: true\n  - name: ryeos.execute.service.vault/list\n    scope: any\n    pass_on: true\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";

fn id(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .expect("fixture identity parses")
}

fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

/// A node with two keys: A acts for identity `a`, B for identity `b`. A
/// holds the role `lead` as an admission; B holds `READ`, passed on by A.
struct Node {
    _tmp: tempfile::TempDir,
    node: NodeIdentity,
    auth: std::path::PathBuf,
    a: Ed25519SigningKey,
    b: Ed25519SigningKey,
}

fn node() -> Node {
    let tmp = tempfile::tempdir().unwrap();
    let node = NodeIdentity::create(&tmp.path().join("node-key.pem")).unwrap();
    let auth = tmp.path().join("auth");
    let planted = Node {
        auth,
        node,
        _tmp: tmp,
        a: Ed25519SigningKey::from_seed(&[151u8; 32]),
        b: Ed25519SigningKey::from_seed(&[152u8; 32]),
    };
    planted.write(
        &planted.a,
        GrantContent {
            identity: id('a'),
            label: "a".to_owned(),
            roles: vec!["lead".to_owned()],
            capabilities: Vec::new(),
            conditions: Vec::new(),
        },
        Issuance::admission(id('a'), "token"),
    );
    planted.write(
        &planted.b,
        GrantContent::direct_any(id('b'), "b", &[READ.to_owned()]),
        Issuance::passed_on(id('a'), &fingerprint(&planted.a)),
    );
    planted
}

impl Node {
    fn write(&self, key: &Ed25519SigningKey, content: GrantContent, issued: Issuance) {
        crate::identity::write_authorized_key_toml(
            &self.auth,
            &fingerprint(key),
            &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
            &content,
            "2026-01-01T00:00:00Z",
            &GrantTerms {
                issued,
                ..GrantTerms::for_tests()
            },
            self.node.signing_key(),
            WildcardPolicy::AllowBootstrap,
        )
        .unwrap();
    }

    fn identity_of(&self, key: &str) -> Option<PrincipalId> {
        if key == fingerprint(&self.a) {
            Some(id('a'))
        } else if key == fingerprint(&self.b) {
            Some(id('b'))
        } else {
            None
        }
    }

    /// Judge B's grant as one request does: scan the files, read the role
    /// `lead` from `role` now, and walk B's issuer.
    fn judge_b(
        &self,
        role: &RefCell<&'static str>,
    ) -> Result<(Vec<Holding>, Vec<(Holding, IssuerRefusal)>), IssuerRefusal> {
        let mut source = DirectoryIssuerGrants::new(
            &self.auth,
            &self.node,
            lillux::time::unix_secs_now(),
            |key| Ok(self.identity_of(key)),
            |name| {
                Role::parse(name, &serde_yaml::from_str(*role.borrow()).unwrap())
                    .map_err(|error| error.to_string())
            },
        )
        .unwrap();
        let presented = source.grants_of(&id('b')).unwrap().remove(0);
        judge_grant(&presented, &mut source)
    }
}

#[test]
fn widening_the_issuers_role_reaches_the_next_check() {
    let node = node();
    let role = RefCell::new(NARROW);

    let (live, dead) = node.judge_b(&role).unwrap();
    assert!(live.iter().all(|holding| holding.capability != READ));
    assert!(
        matches!(
            dead.as_slice(),
            [(holding, IssuerRefusal::NotHolding { link, capability })]
                if holding.capability == READ && *link == id('a') && capability == READ
        ),
        "{dead:?}"
    );

    // The role is widened between two requests; nothing was kept from the
    // first, so the next one reads the wider role and B's entry is live.
    *role.borrow_mut() = WIDE;
    let (live, dead) = node.judge_b(&role).unwrap();
    assert!(dead.is_empty(), "{dead:?}");
    assert!(live.iter().any(|holding| holding.capability == READ));

    // Narrowed again, the next request refuses again.
    *role.borrow_mut() = NARROW;
    let (_, dead) = node.judge_b(&role).unwrap();
    assert_eq!(dead.len(), 1, "{dead:?}");
}

#[test]
fn a_node_that_cannot_resolve_an_issuers_key_fails_to_read() {
    let node = node();
    let mut source = DirectoryIssuerGrants::new(
        &node.auth,
        &node.node,
        lillux::time::unix_secs_now(),
        |key| {
            if key == fingerprint(&node.b) {
                Ok(Some(id('b')))
            } else {
                Err("owner_resolution_unavailable".to_owned())
            }
        },
        |name| {
            Role::parse(name, &serde_yaml::from_str(WIDE).unwrap())
                .map_err(|error| error.to_string())
        },
    )
    .unwrap();
    let presented = source.grants_of(&id('b')).unwrap().remove(0);
    let refusal = judge_grant(&presented, &mut source).unwrap_err();
    assert!(
        matches!(&refusal, IssuerRefusal::Store(cause) if cause.contains("owner_resolution_unavailable")),
        "{refusal:?}"
    );
}

/// A grant written before an entry's own conditions rode on what it passes
/// on holds the name without them: the issuer now holds it only with them,
/// so the older grant stops holding it at use until it is re-issued.
#[test]
fn a_grant_passed_on_without_the_entrys_condition_no_longer_holds_the_name() {
    use crate::condition::Condition;
    use crate::grant_body::{GrantCapability, GrantContent};
    use crate::issuer_chain::{Holding, issuer_holds};
    use ryeos_runtime::grant_check::Scope;

    let mut content = GrantContent::direct_any(id('a'), "operator", &[]);
    content
        .capabilities
        .push(GrantCapability::any(READ).when(Condition::LocalSocket {}));
    let held = direct(&content, &content.capabilities[0]);
    assert!(held.conditions.contains(&Condition::LocalSocket {}));
    let passed = |conditions: Vec<Condition>| Holding {
        capability: READ.to_owned(),
        scope: Scope::Any,
        resources: None,
        conditions,
        pass_on: true,
        max_hops: None,
        hops: 0,
    };
    let holdings = [held];
    assert!(issuer_holds(
        &id('a'),
        &holdings,
        &passed(vec![Condition::LocalSocket {}])
    ));
    assert!(!issuer_holds(&id('a'), &holdings, &passed(Vec::new())));
}
