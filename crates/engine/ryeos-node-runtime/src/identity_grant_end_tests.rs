//! A grant may record its end apart from its lapse: the loader reads it
//! as a canonical time, renewal carries it forward, and a lapse before the
//! end still expires the grant.

use super::*;
use crate::grant_body::{GrantContent, Issuance};

const END: u64 = 4_000;

struct Fixture {
    _dir: tempfile::TempDir,
    auth_dir: std::path::PathBuf,
    node: NodeIdentity,
    fingerprint: String,
    public_key: String,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let node =
        NodeIdentity::from_signing_key(lillux::crypto::Ed25519SigningKey::from_seed(&[71; 32]))
            .unwrap();
    let grantee = lillux::crypto::Ed25519SigningKey::from_seed(&[72; 32]);
    Fixture {
        auth_dir: dir.path().join("authorized_keys"),
        _dir: dir,
        node,
        fingerprint: lillux::signature::compute_fingerprint(&grantee.public_key()),
        public_key: base64::engine::general_purpose::STANDARD
            .encode(grantee.public_key().raw_bytes()),
    }
}

fn granter() -> String {
    format!("fp:{}", "a".repeat(64))
}

fn terms(expires: u64) -> GrantTerms {
    GrantTerms {
        expires_at: GrantExpiry::At(expires),
        authorized_by: AuthorizedBy::principal_request(&granter(), Some("c".repeat(64))),
        issued: Issuance::passed_on(crate::grant_body::test_identity(), &granter()),
    }
}

impl Fixture {
    /// Write a grant that records `ends_at`, as the end-grant act will.
    fn write_ending(&self, expires: u64, ends_at: Option<u64>) {
        let signed = render_ending_authorized_key_toml_for_subject(
            &self.fingerprint,
            &self.public_key,
            &GrantContent::for_tests("grantee", &["ryeos.execute.service.vault/list".to_owned()]),
            "2026-01-01T00:00:00Z",
            &terms(expires),
            ends_at,
            self.node.signing_key(),
            WildcardPolicy::Reject,
            AuthorizedKeySubject::LocalClient,
        )
        .unwrap();
        std::fs::create_dir_all(&self.auth_dir).unwrap();
        std::fs::write(
            self.auth_dir.join(format!("{}.toml", self.fingerprint)),
            signed,
        )
        .unwrap();
    }

    fn load(&self, now: u64) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
        load_verified_authorized_key_at(&self.fingerprint, &self.auth_dir, &self.node, now)
    }
}

#[test]
fn a_recorded_end_loads_as_its_time_and_no_end_loads_as_none() {
    let fx = fixture();
    fx.write_ending(9_000, Some(END));
    assert_eq!(fx.load(1_000).unwrap().unwrap().ends_at, Some(END));
    fx.write_ending(9_000, None);
    assert_eq!(fx.load(1_000).unwrap().unwrap().ends_at, None);
}

#[test]
fn an_end_that_is_not_a_canonical_time_is_refused_naming_ends_at() {
    let fx = fixture();
    fx.write_ending(9_000, Some(END));
    let path = fx.auth_dir.join(format!("{}.toml", fx.fingerprint));
    let text = std::fs::read_to_string(&path).unwrap();
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            if line.starts_with("ends_at") {
                "ends_at = \"none\"".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let signed =
        lillux::signature::sign_content(&format!("{body}\n"), fx.node.signing_key(), "#", None);
    std::fs::write(&path, signed).unwrap();
    let error = fx.load(1_000).unwrap_err();
    let typed = error.downcast_ref::<AuthorizedKeyError>().unwrap();
    assert_eq!(typed.field(), Some("ends_at"), "{typed}");
}

#[test]
fn a_lapse_before_the_end_expires_the_grant_and_from_the_end_the_role_gate_judges_it() {
    let fx = fixture();
    fx.write_ending(2_000, Some(END));
    let error = fx.load(3_000).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<AuthorizedKeyError>(),
        Some(AuthorizedKeyError::Expired { .. })
    ));
    assert!(
        fx.load(END).unwrap().is_some(),
        "from the end the lapse no longer judges it"
    );
}

#[test]
fn renewal_carries_the_recorded_end_forward() {
    let fx = fixture();
    fx.write_ending(2_000, Some(END));
    renew_authorized_key_toml(
        &fx.auth_dir,
        &fx.fingerprint,
        &granter(),
        false,
        &GrantTerms {
            expires_at: GrantExpiry::At(3_500),
            authorized_by: AuthorizedBy::principal_request(&granter(), Some("d".repeat(64))),
            issued: Issuance::passed_on(crate::grant_body::test_identity(), &"e".repeat(64)),
        },
        &fx.node,
    )
    .unwrap();
    let renewed = fx.load(3_000).unwrap().unwrap();
    assert_eq!(renewed.expires_at, GrantExpiry::At(3_500));
    assert_eq!(renewed.ends_at, Some(END));
}
