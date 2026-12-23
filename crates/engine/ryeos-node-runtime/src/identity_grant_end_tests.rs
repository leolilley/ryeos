//! A grant may record its end apart from its lapse: the loader reads it
//! as a canonical time, renewal carries it forward, and a lapse before the
//! end still expires the grant.

use super::*;
use crate::grant_body::{GrantContent, Issuance};

const END: u64 = 4_000;
/// A time far past any test clock.
const FAR: u64 = 4_000_000_000;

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
fn a_lapse_before_the_end_expires_the_grant() {
    let fx = fixture();
    fx.write_ending(2_000, Some(END));
    let error = fx.load(3_000).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<AuthorizedKeyError>(),
        Some(AuthorizedKeyError::Expired { .. })
    ));
}

#[test]
fn an_ended_grant_is_refused_by_every_reader_but_the_one_through_the_end() {
    let fx = fixture();
    fx.write_ending(9_000, Some(END));
    let error = fx.load(END).unwrap_err();
    let typed = error.downcast_ref::<AuthorizedKeyError>().unwrap();
    assert_eq!(typed.code(), "grant_ended", "{typed}");
    let grant = load_verified_authorized_key_unjudged(&fx.fingerprint, &fx.auth_dir, &fx.node)
        .unwrap()
        .unwrap();
    assert_eq!(
        grant.ensure_unexpired(END).unwrap_err().code(),
        "grant_ended"
    );
    assert!(grant.ensure_unexpired(END - 1).is_ok());
    assert!(
        grant.ensure_unexpired_through_end(END + 1_000_000).is_ok(),
        "the role gate judges an ended grant by its leaver roles"
    );
}

#[test]
fn ending_a_grant_records_it_and_an_ended_grant_is_not_changed() {
    let fx = fixture();
    fx.write_ending(FAR, None);
    let by = AuthorizedBy::principal_request(&granter(), Some("f".repeat(64)));
    let ended = end_authorized_key_toml(
        &fx.auth_dir,
        &fx.fingerprint,
        Some(FAR - 10),
        &by,
        &fx.node,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(ended.previous_ends_at, None);
    assert_eq!(fx.load(1_000).unwrap().unwrap().ends_at, Some(FAR - 10));
    // Withdrawn again, the grant is itself.
    end_authorized_key_toml(&fx.auth_dir, &fx.fingerprint, None, &by, &fx.node, |_| {
        Ok(())
    })
    .unwrap();
    assert_eq!(fx.load(1_000).unwrap().unwrap().ends_at, None);
    // A judge that refuses writes nothing.
    let refused = end_authorized_key_toml(
        &fx.auth_dir,
        &fx.fingerprint,
        Some(FAR - 10),
        &by,
        &fx.node,
        |_| anyhow::bail!("refused by the judge"),
    );
    assert!(refused.is_err());
    assert_eq!(fx.load(1_000).unwrap().unwrap().ends_at, None);
    // A grant already past its end is not moved.
    fx.write_ending(FAR, Some(END));
    let error = end_authorized_key_toml(&fx.auth_dir, &fx.fingerprint, None, &by, &fx.node, |_| {
        Ok(())
    })
    .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<AuthorizedKeyEndError>()
            .unwrap()
            .code(),
        "grant_already_ended"
    );
}

#[test]
fn renewal_past_the_recorded_end_is_refused_typed() {
    let fx = fixture();
    fx.write_ending(FAR, Some(END));
    let error = renew_authorized_key_toml(
        &fx.auth_dir,
        &fx.fingerprint,
        &granter(),
        false,
        &terms(FAR),
        &fx.node,
    )
    .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<AuthorizedKeyRenewError>()
            .unwrap()
            .code(),
        "grant_renewal_past_end"
    );
}

#[test]
fn renewal_carries_the_recorded_end_forward() {
    let fx = fixture();
    fx.write_ending(2_000, Some(FAR));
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
    assert_eq!(renewed.ends_at, Some(FAR));
}

#[test]
fn a_grant_that_never_expires_can_be_ended_and_holds_its_end() {
    let fx = fixture();
    // A genesis holder's grant is written without an expiry.
    let signed = render_authorized_key_toml_for_subject(
        &fx.fingerprint,
        &fx.public_key,
        &GrantContent::for_tests("holder", &["ryeos.execute.service.vault/list".to_owned()]),
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::None,
            authorized_by: AuthorizedBy::principal_request(&granter(), None),
            issued: Issuance::genesis(crate::grant_body::test_identity()),
        },
        fx.node.signing_key(),
        WildcardPolicy::AllowBootstrap,
        AuthorizedKeySubject::LocalClient,
    )
    .unwrap();
    std::fs::create_dir_all(&fx.auth_dir).unwrap();
    std::fs::write(fx.auth_dir.join(format!("{}.toml", fx.fingerprint)), signed).unwrap();
    let by = AuthorizedBy::principal_request(&granter(), Some("f".repeat(64)));
    end_authorized_key_toml(
        &fx.auth_dir,
        &fx.fingerprint,
        Some(FAR),
        &by,
        &fx.node,
        |_| Ok(()),
    )
    .unwrap();
    let ended = fx.load(1_000).unwrap().unwrap();
    assert_eq!(ended.ends_at, Some(FAR));
    assert_eq!(
        ended.expires_at,
        GrantExpiry::None,
        "the end leaves expiry as it was"
    );
}

#[test]
fn renewal_without_an_expiry_is_refused_and_writes_nothing() {
    let fx = fixture();
    fx.write_ending(2_000, None);
    let mut never = terms(FAR);
    never.expires_at = GrantExpiry::None;
    let error = renew_authorized_key_toml(
        &fx.auth_dir,
        &fx.fingerprint,
        &granter(),
        false,
        &never,
        &fx.node,
    )
    .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<AuthorizedKeyRenewError>()
            .unwrap()
            .code(),
        "grant_renewal_expiry_required"
    );
    assert_eq!(
        load_verified_authorized_key_unjudged(&fx.fingerprint, &fx.auth_dir, &fx.node)
            .unwrap()
            .unwrap()
            .expires_at,
        GrantExpiry::At(2_000)
    );
}
