//! A grant names the identity that holds it, its roles, its direct
//! capabilities with scope and narrowing, its conditions, a required expiry
//! and how it was issued; the loader refuses a grant that omits or misnames a
//! field, naming the field.

use super::*;
use crate::grant_body::{GrantCapability, GrantContent, GrantScope, Issuance, IssueKind};

struct Fixture {
    _dir: tempfile::TempDir,
    auth_dir: std::path::PathBuf,
    node: NodeIdentity,
    fingerprint: String,
    public_key: String,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let auth_dir = dir.path().join("authorized_keys");
    let node =
        NodeIdentity::from_signing_key(lillux::crypto::Ed25519SigningKey::from_seed(&[41; 32]))
            .unwrap();
    let client = lillux::crypto::Ed25519SigningKey::from_seed(&[42; 32]).public_key();
    Fixture {
        _dir: dir,
        auth_dir,
        node,
        fingerprint: lillux::signature::compute_fingerprint(&client),
        public_key: base64::engine::general_purpose::STANDARD.encode(client.raw_bytes()),
    }
}

fn pid(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

fn terms(issued: Issuance) -> GrantTerms {
    GrantTerms {
        expires_at: GrantExpiry::At(4_102_444_800),
        authorized_by: AuthorizedBy::principal_request(&"a".repeat(64), Some("b".repeat(64))),
        issued,
    }
}

fn passed_on() -> Issuance {
    Issuance::passed_on(pid('2'), &"a".repeat(64))
}

/// Most fixtures name a role, which only an admission may.
fn admitted() -> Issuance {
    Issuance::admission(pid('5'), "admission:0123456789ab")
}

impl Fixture {
    fn write(&self, content: &GrantContent, terms: &GrantTerms) -> std::path::PathBuf {
        write_authorized_key_toml(
            &self.auth_dir,
            &self.fingerprint,
            &self.public_key,
            content,
            "2026-12-12T00:00:00Z",
            terms,
            self.node.signing_key(),
            WildcardPolicy::Reject,
        )
        .unwrap()
    }

    fn load(&self) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
        load_verified_authorized_key_at(&self.fingerprint, &self.auth_dir, &self.node, 10)
    }

    /// The body of the grant on disk, without its signature line.
    fn body(&self) -> String {
        let raw = std::fs::read_to_string(self.auth_dir.join(format!("{}.toml", self.fingerprint)))
            .unwrap();
        raw.split_once('\n').unwrap().1.to_owned()
    }

    /// Replace the grant with `body`, signed by the node.
    fn write_body(&self, body: &str) {
        let signed = lillux::signature::sign_content(body, self.node.signing_key(), "#", None);
        std::fs::write(
            self.auth_dir.join(format!("{}.toml", self.fingerprint)),
            signed,
        )
        .unwrap();
    }

    /// The field the loader names when it refuses the grant on disk.
    fn refused_field(&self) -> String {
        let error = self.load().unwrap_err();
        let typed = error
            .downcast_ref::<AuthorizedKeyError>()
            .unwrap_or_else(|| panic!("untyped refusal: {error:#}"));
        assert_eq!(typed.code(), "grant_field_invalid", "{typed}");
        typed.field().unwrap().to_owned()
    }
}

fn content_with(scope: GrantScope, resources: Option<Vec<String>>) -> GrantContent {
    GrantContent {
        identity: pid('1'),
        label: "laptop".to_owned(),
        roles: vec!["reviewer".to_owned()],
        capabilities: vec![GrantCapability {
            name: "ryeos.execute.service.projects/get".to_owned(),
            scope,
            resources,
            pass_on: true,
            conditions: Vec::new(),
        }],
        conditions: Vec::new(),
    }
}

#[test]
fn a_grant_with_identity_role_named_owners_and_one_resource_loads_each_field() {
    let fx = fixture();
    let content = content_with(
        GrantScope::NamedOwners(vec![pid('3')]),
        Some(vec!["project-one".to_owned()]),
    );
    fx.write(&content, &terms(admitted()));
    let grant = fx.load().unwrap().unwrap();
    assert_eq!(grant.content, content);
    assert_eq!(grant.content.identity, pid('1'));
    assert_eq!(grant.content.roles, ["reviewer"]);
    assert_eq!(
        grant.content.capabilities[0].scope,
        GrantScope::NamedOwners(vec![pid('3')])
    );
    assert_eq!(
        grant.content.capabilities[0].resources.as_deref(),
        Some(&["project-one".to_owned()][..])
    );
    assert!(grant.content.conditions.is_empty());
    assert_eq!(grant.label(), "laptop");
    assert_eq!(grant.issued, admitted());
    assert_eq!(grant.expires_at, GrantExpiry::At(4_102_444_800));
}

#[test]
fn each_scope_form_loads() {
    for scope in [
        GrantScope::Own,
        GrantScope::NamedOwners(vec![pid('3'), pid('4')]),
        GrantScope::Any,
    ] {
        let fx = fixture();
        fx.write(&content_with(scope.clone(), None), &terms(admitted()));
        let grant = fx.load().unwrap().unwrap();
        assert_eq!(grant.content.capabilities[0].scope, scope);
    }
}

#[test]
fn each_issue_kind_loads() {
    for issued in [
        passed_on(),
        Issuance::admission(pid('5'), "admission:0123456789ab"),
    ] {
        let fx = fixture();
        let mut content = content_with(GrantScope::Any, None);
        if issued.kind == IssueKind::PassedOn {
            content.roles.clear();
        }
        fx.write(&content, &terms(issued.clone()));
        let grant = fx.load().unwrap().unwrap();
        assert_eq!(grant.issued, issued);
    }
    let admission = Issuance::admission(pid('5'), "admission:0123456789ab");
    assert_eq!(admission.kind, IssueKind::Admission);
    assert_eq!(passed_on().kind, IssueKind::PassedOn);
}

#[test]
fn a_capability_with_no_scope_is_refused_naming_it() {
    let fx = fixture();
    fx.write(&content_with(GrantScope::Any, None), &terms(admitted()));
    let body = fx.body().replace("scope = \"any\"\n", "");
    assert!(!body.contains("scope ="), "{body}");
    fx.write_body(&body);
    assert_eq!(fx.refused_field(), "capabilities[0].scope");
}

#[test]
fn a_grant_with_no_expiry_field_is_refused_naming_it() {
    let fx = fixture();
    fx.write(&content_with(GrantScope::Any, None), &terms(admitted()));
    let body: String = fx
        .body()
        .lines()
        .filter(|line| !line.starts_with("expires_at"))
        .map(|line| format!("{line}\n"))
        .collect();
    fx.write_body(&body);
    assert_eq!(fx.refused_field(), "expires_at");
}

#[test]
fn a_grant_with_an_unknown_field_is_refused_naming_it() {
    let fx = fixture();
    fx.write(&content_with(GrantScope::Any, None), &terms(admitted()));
    fx.write_body(&format!("delegable = true\n{}", fx.body()));
    assert_eq!(fx.refused_field(), "delegable");

    fx.write(&content_with(GrantScope::Any, None), &terms(admitted()));
    let body = fx
        .body()
        .replace("scope = \"any\"\n", "scope = \"any\"\nhops = 2\n");
    fx.write_body(&body);
    assert_eq!(fx.refused_field(), "capabilities[0].hops");
}

#[test]
fn a_grant_with_an_invalid_role_name_is_refused_naming_it() {
    let fx = fixture();
    fx.write(&content_with(GrantScope::Any, None), &terms(admitted()));
    let body = fx.body().replace(
        "roles = [\"reviewer\"]",
        "roles = [\"reviewer\", \"Full Access\"]",
    );
    fx.write_body(&body);
    assert_eq!(fx.refused_field(), "roles[1]");
    // The writer applies the same rule.
    let mut content = content_with(GrantScope::Any, None);
    content.roles = vec!["Full Access".to_owned()];
    let error = write_authorized_key_toml(
        &fx.auth_dir,
        &fx.fingerprint,
        &fx.public_key,
        &content,
        "2026-12-12T00:00:00Z",
        &terms(admitted()),
        fx.node.signing_key(),
        WildcardPolicy::Reject,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("roles[0]"), "{error:#}");
}

#[test]
fn a_grant_with_conditions_loads_each_and_a_malformed_one_is_refused_naming_it() {
    let fx = fixture();
    let mut content = content_with(GrantScope::Any, None);
    content.conditions = vec![
        crate::condition::Condition::LocalSocket {},
        crate::condition::Condition::OriginSite {
            site: "site:home".to_owned(),
        },
    ];
    fx.write(&content, &terms(admitted()));
    assert_eq!(
        fx.load().unwrap().unwrap().content.conditions,
        content.conditions
    );

    fx.write(&content_with(GrantScope::Any, None), &terms(admitted()));
    for malformed in [
        "conditions = [{ fact = \"origin_site\", site = \"not a site\" }]",
        "conditions = [{ fact = \"local_socket\" }, { fact = \"local_socket\" }]",
        "conditions = [\"local_socket\"]",
    ] {
        let body = fx.body().replace("conditions = []", malformed);
        fx.write_body(&body);
        let field = fx.refused_field();
        assert!(field.starts_with("conditions"), "{malformed}: {field}");
        fx.write(&content_with(GrantScope::Any, None), &terms(admitted()));
    }
}

#[test]
fn an_empty_narrowing_is_refused_naming_it() {
    let fx = fixture();

    fx.write(
        &content_with(GrantScope::Any, Some(vec!["project-one".to_owned()])),
        &terms(admitted()),
    );
    let body = fx
        .body()
        .replace("resources = [\"project-one\"]", "resources = []");
    fx.write_body(&body);
    assert_eq!(fx.refused_field(), "capabilities[0].resources");
}

#[test]
fn an_explicit_none_expiry_loads_and_never_is_refused() {
    let fx = fixture();
    let terms = GrantTerms {
        expires_at: GrantExpiry::None,
        authorized_by: AuthorizedBy::principal_request(&fx.fingerprint, None),
        issued: Issuance::genesis(pid('9')),
    };
    write_authorized_key_toml(
        &fx.auth_dir,
        &fx.fingerprint,
        &fx.public_key,
        &GrantContent::direct_any(pid('1'), "first holder", &["*".to_owned()]),
        "2026-12-12T00:00:00Z",
        &terms,
        fx.node.signing_key(),
        WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
    assert!(
        fx.body().contains("expires_at = \"none\"\n"),
        "{}",
        fx.body()
    );
    let grant = fx.load().unwrap().unwrap();
    assert_eq!(grant.expires_at, GrantExpiry::None);
    assert_eq!(grant.issued.evidence.as_deref(), Some("genesis"));

    fx.write_body(
        &fx.body()
            .replace("expires_at = \"none\"", "expires_at = \"never\""),
    );
    assert_eq!(fx.refused_field(), "expires_at");
}

#[test]
fn a_grant_naming_a_role_holds_its_name_and_none_of_its_capabilities() {
    // What the role gives; the grant must not copy any of it.
    let role_capabilities = [
        "ryeos.execute.service.threads/list",
        "ryeos.execute.service.projects/get",
        "ryeos.fetch.item.read",
    ];
    let fx = fixture();
    let content = GrantContent {
        identity: pid('1'),
        label: "member".to_owned(),
        roles: vec!["project-reviewer".to_owned()],
        capabilities: Vec::new(),
        conditions: Vec::new(),
    };
    let path = fx.write(&content, &terms(admitted()));
    let bytes = std::fs::read_to_string(path).unwrap();
    assert!(bytes.contains("project-reviewer"), "{bytes}");
    for capability in role_capabilities {
        assert!(!bytes.contains(capability), "{capability} in {bytes}");
    }
    let grant = fx.load().unwrap().unwrap();
    assert!(grant.gate_scopes().is_empty());
}

#[test]
fn only_direct_capabilities_at_scope_any_with_no_narrowing_reach_the_gate() {
    let fx = fixture();
    let content = GrantContent {
        identity: pid('1'),
        label: "laptop".to_owned(),
        roles: vec!["reviewer".to_owned()],
        capabilities: vec![
            GrantCapability::any("ryeos.execute.service.threads/list"),
            GrantCapability {
                name: "ryeos.execute.service.threads/get".to_owned(),
                scope: GrantScope::Own,
                resources: None,
                pass_on: true,
                conditions: Vec::new(),
            },
            GrantCapability {
                name: "ryeos.execute.service.projects/get".to_owned(),
                scope: GrantScope::Any,
                resources: Some(vec!["project-one".to_owned()]),
                pass_on: true,
                conditions: Vec::new(),
            },
            GrantCapability {
                name: "ryeos.execute.service.vault/list".to_owned(),
                scope: GrantScope::NamedOwners(vec![pid('3')]),
                resources: None,
                pass_on: true,
                conditions: Vec::new(),
            },
        ],
        conditions: Vec::new(),
    };
    fx.write(&content, &terms(admitted()));
    let grant = fx.load().unwrap().unwrap();
    assert_eq!(grant.gate_scopes(), ["ryeos.execute.service.threads/list"]);
}

#[test]
fn only_the_key_that_passed_a_grant_on_granted_it() {
    let fx = fixture();
    let mut content = content_with(GrantScope::Any, None);
    content.roles.clear();
    fx.write(&content, &terms(passed_on()));
    let grant = fx.load().unwrap().unwrap();
    assert!(grant.was_granted_by(&format!("fp:{}", "a".repeat(64))));
    assert!(!grant.was_granted_by(&"c".repeat(64)));

    // The admitted key signs its own claim, but an admission was made for
    // the node: no key granted it.
    let admission = GrantTerms {
        expires_at: GrantExpiry::At(4_102_444_800),
        authorized_by: AuthorizedBy::principal_request(&fx.fingerprint, None),
        issued: Issuance::admission(pid('5'), "admission:0123456789ab"),
    };
    fx.write(&content_with(GrantScope::Any, None), &admission);
    let grant = fx.load().unwrap().unwrap();
    assert!(!grant.was_granted_by(&fx.fingerprint));
}

#[test]
fn a_genesis_grant_is_refused_once_its_key_acts_for_another_identity() {
    let holder = crate::grant_body::test_identity();
    let other: PrincipalId = format!("pid:v1:{}", "8".repeat(64)).parse().unwrap();
    let content = GrantContent::for_tests("genesis", &["*".to_owned()]);
    assert_eq!(content.identity, holder);
    let genesis = Issuance::genesis(other.clone());
    let fp = "a".repeat(64);
    refuse_moved_genesis_holder(&fp, &content, &genesis, Some(&holder))
        .expect("the key still acts for the identity genesis named");
    refuse_moved_genesis_holder(&fp, &content, &genesis, None)
        .expect("a node that resolves no identity judges nothing here");
    let refusal = refuse_moved_genesis_holder(&fp, &content, &genesis, Some(&other)).unwrap_err();
    assert_eq!(refusal.code(), "genesis_holder_moved");
    assert!(
        refusal.to_string().contains(&other.to_string()),
        "{refusal}"
    );
    // A grant issued by an act is not judged by this rule.
    refuse_moved_genesis_holder(
        &fp,
        &content,
        &Issuance::admission(other.clone(), "admission-token"),
        Some(&other),
    )
    .expect("only a genesis grant is tied to the identity it names");
}

#[test]
fn a_grant_signed_in_the_form_used_before_the_envelope_names_the_set_up_again_step() {
    let fx = fixture();
    fx.write(&content_with(GrantScope::Any, None), &terms(admitted()));
    let path = fx.auth_dir.join(format!("{}.toml", fx.fingerprint));
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(raw.contains(":ed25519."), "{raw}");
    std::fs::write(&path, raw.replacen(":ed25519.", ":", 1)).unwrap();
    let text = format!("{:#}", fx.load().unwrap_err());
    assert!(text.contains("signature_malformed"), "{text}");
    assert!(text.contains("set the node up again"), "{text}");
}
