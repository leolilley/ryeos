use std::path::PathBuf;

use super::*;
use crate::act_applier::{Act, FileWrite};
use crate::grant_body::{GrantCapability, GrantContent, Issuance, PrincipalId};
use crate::identity::{GrantExpiry, GrantTerms, WildcardPolicy};

const ISSUE: &str = "ryeos.execute.service.identity/authorize-key";
const ROLE_CHANGE: &str = "ryeos.offline.node.role-change";
const OTHER: &str = "ryeos.execute.service.threads/list";
const NOW: u64 = 1_000_000;

struct Node {
    _dir: tempfile::TempDir,
    root: PathBuf,
    auth: PathBuf,
    node: NodeIdentity,
}

fn node() -> Node {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let auth = root.join("auth");
    std::fs::create_dir_all(&auth).unwrap();
    let node =
        NodeIdentity::from_signing_key(lillux::crypto::signing_key_from_seed(&[9; 32])).unwrap();
    Node {
        _dir: dir,
        root,
        auth,
        node,
    }
}

fn capabilities() -> PowerCapabilities {
    PowerCapabilities {
        issue_grants: vec![ISSUE.to_owned()],
        change_roles: vec![ROLE_CHANGE.to_owned()],
    }
}

fn owner(tag: u8) -> PrincipalId {
    format!("pid:v1:{}", format!("{tag:02x}").repeat(32))
        .parse()
        .unwrap()
}

fn role(capabilities: &[&str]) -> Role {
    let mut yaml = String::from("capabilities:\n");
    for name in capabilities {
        yaml.push_str(&format!("  - name: {name}\n    scope: any\n"));
    }
    if capabilities.is_empty() {
        yaml = "capabilities: []\n".to_owned();
    }
    yaml.push_str(ROLE_TAIL);
    Role::parse("admin", &serde_yaml::from_str(&yaml).unwrap()).unwrap()
}

const ROLE_TAIL: &str = "expiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: true\nleaver_role: none\n";

/// What a grant file holds and how it was issued.
struct Grant {
    seed: u8,
    capabilities: Vec<GrantCapability>,
    roles: Vec<String>,
    issued: Issuance,
    expires_at: GrantExpiry,
}

impl Grant {
    fn direct(seed: u8, names: &[&str]) -> Self {
        Self {
            seed,
            capabilities: names
                .iter()
                .map(|name| GrantCapability::any((*name).to_owned()))
                .collect(),
            roles: Vec::new(),
            issued: Issuance::admission(owner(seed), "test-fixture"),
            expires_at: GrantExpiry::At(4_102_444_800),
        }
    }

    fn under_role(seed: u8, role: &str) -> Self {
        Self {
            roles: vec![role.to_owned()],
            ..Self::direct(seed, &[])
        }
    }
}

impl Node {
    /// Write `grant`'s file and return its fingerprint.
    fn plant(&self, grant: Grant) -> String {
        let key = lillux::crypto::signing_key_from_seed(&[grant.seed; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
        let mut content = GrantContent::for_tests("holder", &[]);
        content.identity = owner(grant.seed);
        content.capabilities = grant.capabilities;
        content.roles = grant.roles;
        crate::identity::write_authorized_key_toml(
            &self.auth,
            &fingerprint,
            &base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                key.public_key().raw_bytes(),
            ),
            &content,
            "2026-01-01T00:00:00Z",
            &GrantTerms {
                expires_at: grant.expires_at,
                issued: grant.issued,
                ..GrantTerms::for_tests()
            },
            self.node.signing_key(),
            WildcardPolicy::AllowBootstrap,
        )
        .unwrap();
        fingerprint
    }

    fn file(&self, fingerprint: &str) -> PathBuf {
        PathBuf::from("auth").join(format!("{fingerprint}.toml"))
    }

    fn digest(&self, fingerprint: &str) -> String {
        lillux::sha256_hex(&std::fs::read(self.root.join(self.file(fingerprint))).unwrap())
    }

    fn act(&self, writes: Vec<FileWrite>) -> Act {
        Act {
            kind: "test".to_owned(),
            actor: owner(1),
            subject: None,
            act: serde_json::json!({}),
            writes,
        }
    }

    fn remove(&self, fingerprint: &str) -> Act {
        self.act(vec![FileWrite::remove(
            self.file(fingerprint),
            self.digest(fingerprint),
        )])
    }

    fn revoke(&self, fingerprint: &str) -> Act {
        self.act(vec![FileWrite::put(
            PathBuf::from("revoked").join(format!("{}.toml", self.digest(fingerprint))),
            b"tombstone".to_vec(),
            None,
        )])
    }

    /// What `acts` do to each power, roles read from `roles` (a name listed
    /// with `None` fails to read).
    fn outcomes_of(&self, acts: &[Act], roles: &[(&str, Option<Role>)]) -> Vec<(Power, Outcome)> {
        let before = read_holdings(&self.auth, &self.node).unwrap();
        let mut after = read_holdings(&self.auth, &self.node).unwrap();
        let writes: Vec<&FileWrite> = acts.iter().flat_map(|act| &act.writes).collect();
        after.apply(&self.root, &self.auth, &self.node, &writes);
        let mut read_role = |name: &str| match roles.iter().find(|(role, _)| *role == name) {
            Some((_, Some(role))) => RoleRead::Role(role.clone()),
            Some((_, None)) => RoleRead::Failed("role_unavailable: disk error".to_owned()),
            None => RoleRead::Absent,
        };
        outcomes(&before, &after, &capabilities(), NOW, &mut read_role)
    }

    /// The powers `acts` would empty, roles read from `roles`.
    fn emptied_by(&self, acts: &[Act], roles: &[(&str, Role)]) -> Vec<(Power, Vec<String>)> {
        let roles: Vec<(&str, Option<Role>)> = roles
            .iter()
            .map(|(name, role)| (*name, Some(role.clone())))
            .collect();
        self.outcomes_of(acts, &roles)
            .into_iter()
            .map(|(power, outcome)| match outcome {
                Outcome::Emptied(had) => (power, had),
                Outcome::Unknown(unknown) => panic!("{power:?} unknown: {unknown:?}"),
            })
            .collect()
    }

    fn powers(&self, acts: &[Act], roles: &[(&str, Role)]) -> Vec<Power> {
        self.emptied_by(acts, roles)
            .into_iter()
            .map(|(power, _)| power)
            .collect()
    }
}

#[test]
fn last_holder_removing_the_only_issuing_grant_empties_the_power() {
    let node = node();
    let operator = node.plant(Grant::direct(1, &[ISSUE]));
    node.plant(Grant::direct(2, &[OTHER]));
    let emptied = node.emptied_by(&[node.remove(&operator)], &[]);
    assert_eq!(emptied, vec![(Power::IssueGrants, vec![operator])]);
}

#[test]
fn last_holder_revoking_the_only_issuing_grant_empties_the_power() {
    let node = node();
    let operator = node.plant(Grant::direct(1, &[ISSUE]));
    assert_eq!(
        node.powers(&[node.revoke(&operator)], &[]),
        vec![Power::IssueGrants]
    );
}

#[test]
fn last_holder_a_second_holder_keeps_the_power() {
    let node = node();
    let operator = node.plant(Grant::direct(1, &[ISSUE]));
    node.plant(Grant::direct(2, &[ISSUE]));
    assert!(node.powers(&[node.remove(&operator)], &[]).is_empty());
}

#[test]
fn last_holder_a_wildcard_and_a_role_hold_the_powers() {
    let node = node();
    let star = node.plant(Grant::direct(1, &["*"]));
    let admin = node.plant(Grant::under_role(2, "admin"));
    let roles = [("admin", role(&[ISSUE, ROLE_CHANGE]))];
    assert!(
        node.powers(&[node.remove(&star)], &roles).is_empty(),
        "the role's holder still holds both powers"
    );
    assert_eq!(
        node.powers(&[node.remove(&star), node.remove(&admin)], &roles),
        vec![Power::IssueGrants, Power::ChangeRoles],
        "acts applied together are judged on what they leave together"
    );
}

#[test]
fn last_holder_a_wildcard_does_not_hold_role_change_and_the_exact_entry_does() {
    let node = node();
    node.plant(Grant::direct(1, &["*"]));
    node.plant(Grant::under_role(3, "everything"));
    let exact = node.plant(Grant::direct(2, &[ROLE_CHANGE]));
    let roles = [("everything", role(&["\"*\"", "\"ryeos.offline.*\""]))];
    assert_eq!(
        node.powers(&[node.remove(&exact)], &roles),
        vec![Power::ChangeRoles],
        "a wildcard, direct or through a role, still holds issuing but not role change"
    );
}

#[test]
fn last_holder_losing_either_power_alone_is_named() {
    let node = node();
    node.plant(Grant::direct(1, &[ISSUE]));
    let roles_holder = node.plant(Grant::direct(2, &[ROLE_CHANGE]));
    assert_eq!(
        node.powers(&[node.remove(&roles_holder)], &[]),
        vec![Power::ChangeRoles]
    );
}

#[test]
fn last_holder_a_role_edit_that_drops_the_power_from_its_only_holder_empties_it() {
    let node = node();
    node.plant(Grant::direct(1, &[ISSUE]));
    node.plant(Grant::under_role(2, "admin"));
    let edit = node.act(vec![FileWrite::put(
        PathBuf::from(crate::authority_log::node_roles::NODE_ROLES_DIR).join("admin.yaml"),
        format!("capabilities: []\n{ROLE_TAIL}").into_bytes(),
        Some("0".repeat(64)),
    )]);
    let roles = [("admin", role(&[ROLE_CHANGE]))];
    assert_eq!(node.powers(&[edit], &roles), vec![Power::ChangeRoles]);
}

#[test]
fn last_holder_a_node_with_no_holder_before_the_act_is_not_refused() {
    let node = node();
    let other = node.plant(Grant::direct(1, &[OTHER]));
    assert!(node.powers(&[node.remove(&other)], &[]).is_empty());
}

#[test]
fn last_holder_a_self_enrolled_grant_does_not_hold_a_power() {
    let node = node();
    let operator = node.plant(Grant::direct(1, &[ISSUE, ROLE_CHANGE]));
    let operator_fp = format!("fp:{operator}");
    node.plant(Grant {
        issued: Issuance::enrolled(owner(1), &operator_fp, "self-enrolment:test"),
        ..Grant::direct(2, &[ISSUE, ROLE_CHANGE])
    });
    assert_eq!(
        node.powers(&[node.remove(&operator)], &[]),
        vec![Power::IssueGrants, Power::ChangeRoles],
        "the enrolled grant does not keep either power"
    );
}

#[test]
fn last_holder_a_passed_on_grant_reaching_named_owners_does_not_hold_a_power() {
    let node = node();
    let operator = node.plant(Grant::direct(1, &[ISSUE]));
    let mut narrowed = Grant::direct(2, &[]);
    narrowed.capabilities = vec![GrantCapability {
        scope: crate::grant_body::GrantScope::NamedOwners(vec![owner(3)]),
        ..GrantCapability::any(ISSUE.to_owned())
    }];
    narrowed.issued = Issuance::passed_on(owner(1), &format!("fp:{operator}"));
    node.plant(narrowed);
    assert_eq!(
        node.powers(&[node.remove(&operator)], &[]),
        vec![Power::IssueGrants]
    );
}

#[test]
fn last_holder_an_expired_grant_does_not_hold_and_a_future_expiry_does() {
    let node = node();
    let operator = node.plant(Grant::direct(1, &[ISSUE]));
    node.plant(Grant {
        expires_at: GrantExpiry::At(NOW - 1),
        ..Grant::direct(2, &[ISSUE])
    });
    assert_eq!(
        node.powers(&[node.remove(&operator)], &[]),
        vec![Power::IssueGrants],
        "a lapsed grant holds nothing"
    );
    node.plant(Grant {
        expires_at: GrantExpiry::At(NOW + 60),
        ..Grant::direct(3, &[ISSUE])
    });
    assert!(
        node.powers(&[node.remove(&operator)], &[]).is_empty(),
        "an expiry that has not fallen still counts"
    );
}

#[test]
fn last_holder_a_new_grant_file_never_runs_the_check() {
    let node = node();
    let operator = node.plant(Grant::direct(1, &[ISSUE]));
    let add = node.act(vec![FileWrite::put(
        node.file(&"ab".repeat(32)),
        b"grant".to_vec(),
        None,
    )]);
    assert!(!touches_authority(
        &node.root,
        &node.auth,
        &[&add.writes[0]]
    ));
    let remove = node.remove(&operator);
    assert!(touches_authority(
        &node.root,
        &node.auth,
        &[&remove.writes[0]]
    ));
}

#[test]
fn last_holder_a_role_that_does_not_read_makes_the_outcome_unknown_not_emptied() {
    let node = node();
    let operator = node.plant(Grant::direct(1, &[ISSUE]));
    let admin = node.plant(Grant::under_role(2, "admin"));
    let outcomes = node.outcomes_of(&[node.remove(&operator)], &[("admin", None)]);
    assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    let (power, Outcome::Unknown(unknown)) = &outcomes[0] else {
        panic!("{outcomes:?}");
    };
    assert_eq!(*power, Power::IssueGrants);
    assert_eq!(unknown[0].0, admin);
    assert!(unknown[0].1.contains("role_unavailable"), "{unknown:?}");
}

#[test]
fn last_holder_a_grant_file_that_does_not_read_makes_the_outcome_unknown() {
    let node = node();
    let operator = node.plant(Grant::direct(1, &[ISSUE]));
    std::fs::write(
        node.auth.join(format!("{}.toml", "cd".repeat(32))),
        b"not a grant",
    )
    .unwrap();
    let outcomes = node.outcomes_of(&[node.remove(&operator)], &[]);
    assert!(
        matches!(&outcomes[..], [(Power::IssueGrants, Outcome::Unknown(unknown))] if unknown[0].0 == "cd".repeat(32)),
        "{outcomes:?}"
    );
}

#[test]
fn last_holder_an_unreadable_grant_the_act_leaves_alone_changes_nothing_for_a_power_with_no_holder()
{
    let node = node();
    let other = node.plant(Grant::direct(1, &[OTHER]));
    std::fs::write(
        node.auth.join(format!("{}.toml", "cd".repeat(32))),
        b"not a grant",
    )
    .unwrap();
    assert!(node.outcomes_of(&[node.remove(&other)], &[]).is_empty());
}

impl Node {
    /// Give the node what the whole check reads: its public identity (the
    /// signer registry's root) and an `authority_change` policy.
    fn with_policy(self, sealable: bool) -> Self {
        self.node
            .write_public_identity(&ryeos_engine::trust::node_public_identity_path(&self.root))
            .unwrap();
        let policies = std::collections::BTreeMap::from([(
            "authority_change".to_owned(),
            serde_json::json!({
                "schema": 1,
                "run_on_grant_narrowing": "next_step",
                "node_may_be_sealed": sealable,
                "one_key_change_delay_secs": 0,
            }),
        )]);
        crate::node_policy::generation::test_support::install_signed_generation(
            &self.root, &self.node, &policies, None,
        );
        self
    }

    fn judged(&self, acts: &[Act], seal: bool) -> Result<Vec<Power>, ActRefusal> {
        let writes: Vec<&FileWrite> = acts.iter().flat_map(|act| &act.writes).collect();
        judge(&self.root, &self.auth, &self.node, NOW, &writes, seal)
    }
}

fn code(result: Result<Vec<Power>, ActRefusal>) -> &'static str {
    match result {
        Err(ActRefusal::Refused { code, .. }) => code,
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

#[test]
fn last_holder_emptying_a_power_unsealed_is_refused_even_where_sealing_is_allowed() {
    let node = node().with_policy(true);
    let holder = node.plant(Grant::direct(1, &[ROLE_CHANGE]));
    assert_eq!(
        code(node.judged(&[node.remove(&holder)], false)),
        LAST_HOLDER_CODE
    );
}

#[test]
fn last_holder_a_seal_where_the_policy_allows_it_is_admitted_and_names_the_powers() {
    let node = node().with_policy(true);
    let holder = node.plant(Grant::direct(1, &[ROLE_CHANGE]));
    assert_eq!(
        node.judged(&[node.remove(&holder)], true).unwrap(),
        vec![Power::ChangeRoles]
    );
}

#[test]
fn last_holder_a_seal_where_the_policy_forbids_it_is_refused() {
    let node = node().with_policy(false);
    let holder = node.plant(Grant::direct(1, &[ROLE_CHANGE]));
    assert_eq!(
        code(node.judged(&[node.remove(&holder)], true)),
        SEAL_NOT_ALLOWED_CODE
    );
}

#[test]
fn last_holder_a_seal_on_an_act_that_empties_nothing_is_refused() {
    let node = node().with_policy(true);
    let holder = node.plant(Grant::direct(1, &[ROLE_CHANGE]));
    node.plant(Grant::direct(2, &[ROLE_CHANGE]));
    assert_eq!(
        code(node.judged(&[node.remove(&holder)], true)),
        SEAL_NOT_NEEDED_CODE
    );
    let unrelated = node.act(vec![FileWrite::put(
        node.file(&"ab".repeat(32)),
        b"grant".to_vec(),
        None,
    )]);
    assert_eq!(
        code(node.judged(&[unrelated], true)),
        SEAL_NOT_NEEDED_CODE,
        "an act the check never reads seals nothing either"
    );
}

#[test]
fn last_holder_service_items_that_do_not_read_answer_typed_unavailable() {
    let node = node().with_policy(false);
    let holder = node.plant(Grant::direct(1, &[ROLE_CHANGE]));
    // A registration directory that holds something other than a
    // registration: the bundles do not read, unlike a node with none.
    let registrations = node.root.join(".ryeos/node/bundles");
    std::fs::create_dir_all(&registrations).unwrap();
    std::fs::write(registrations.join("broken.yaml"), b"not a registration").unwrap();
    let refused = node.judged(&[node.remove(&holder)], false).unwrap_err();
    let ActRefusal::Refused { code, detail } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(code, HOLDERS_UNAVAILABLE_CODE);
    assert!(detail.contains("service items"), "{detail}");
}

#[test]
fn last_holder_a_role_edit_is_judged_though_the_role_on_disk_is_already_the_edit() {
    // At sign time and at the start the edited file is what is on disk, so
    // the role read before the act shows the edit (here it gives nothing),
    // or does not read at all; its holder still counts as one before.
    let node = node();
    node.plant(Grant::direct(1, &[ISSUE]));
    let admin = node.plant(Grant::under_role(2, "admin"));
    let file = PathBuf::from(crate::authority_log::node_roles::NODE_ROLES_DIR).join("admin.yaml");
    // While the disk is as the log records it (here: no file, no record), the
    // role read before is the truth, and a role that gave nothing empties
    // nothing.
    assert!(
        node.emptied_by(
            &[node.act(vec![FileWrite::put(
                file.clone(),
                format!("capabilities: []\n{ROLE_TAIL}").into_bytes(),
                None,
            )])],
            &[("admin", role(&[]))]
        )
        .is_empty()
    );
    // The edit on disk, which the log does not record.
    std::fs::create_dir_all(node.root.join(&file).parent().unwrap()).unwrap();
    std::fs::write(
        node.root.join(&file),
        format!("capabilities: []\n{ROLE_TAIL}"),
    )
    .unwrap();
    let edit = || {
        node.act(vec![FileWrite::put(
            PathBuf::from(crate::authority_log::node_roles::NODE_ROLES_DIR).join("admin.yaml"),
            format!("capabilities: []\n{ROLE_TAIL}").into_bytes(),
            Some("0".repeat(64)),
        )])
    };
    assert_eq!(
        node.emptied_by(&[edit()], &[("admin", role(&[]))]),
        vec![(Power::ChangeRoles, vec![admin.clone()])]
    );
    assert_eq!(
        node.outcomes_of(&[edit()], &[("admin", None)]),
        vec![(Power::ChangeRoles, Outcome::Emptied(vec![admin]))]
    );
}

#[test]
fn last_holder_a_grant_rewrite_that_only_adds_needs_no_registry_or_service_items() {
    // No public identity and no service items: the signer registry and the
    // powers' capabilities do not read. A top-up keeps all the grant gave,
    // so it is judged without them; a removal still needs them.
    let node = node();
    let holder = node.plant(Grant::direct(1, &[ISSUE]));
    let wider = self::node();
    wider.plant(Grant::direct(1, &[ISSUE, ROLE_CHANGE]));
    let top_up = node.act(vec![FileWrite::put(
        node.file(&holder),
        std::fs::read(wider.root.join(wider.file(&holder))).unwrap(),
        Some(node.digest(&holder)),
    )]);
    assert_eq!(node.judged(&[top_up], false).unwrap(), Vec::<Power>::new());
    let narrower = self::node();
    narrower.plant(Grant::direct(1, &[]));
    let narrowing = node.act(vec![FileWrite::put(
        node.file(&holder),
        std::fs::read(narrower.root.join(narrower.file(&holder))).unwrap(),
        Some(node.digest(&holder)),
    )]);
    assert_eq!(
        code(node.judged(&[narrowing], false)),
        HOLDERS_UNAVAILABLE_CODE
    );
    assert_eq!(
        code(node.judged(&[node.remove(&holder)], false)),
        HOLDERS_UNAVAILABLE_CODE
    );
}

#[test]
fn last_holder_a_role_file_that_does_not_read_is_unavailable_not_last_holder() {
    // Whether the disk holds the edit is not known when the role file does
    // not read (here a directory stands at its path): that is a read error,
    // answered as the check's other read errors are.
    let node = node();
    node.plant(Grant::direct(1, &[ISSUE]));
    node.plant(Grant::under_role(2, "admin"));
    let file = PathBuf::from(crate::authority_log::node_roles::NODE_ROLES_DIR).join("admin.yaml");
    std::fs::create_dir_all(node.root.join(&file)).unwrap();
    let edit = node.act(vec![FileWrite::put(
        file,
        format!("capabilities: []\n{ROLE_TAIL}").into_bytes(),
        None,
    )]);
    assert_eq!(code(node.judged(&[edit], false)), HOLDERS_UNAVAILABLE_CODE);
}
