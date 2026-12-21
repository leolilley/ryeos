use lillux::crypto::Ed25519SigningKey;

use super::super::{
    KeyCustody, PrincipalEventKind, PrincipalHeadRelation, PrincipalRecord, PrincipalRecordRefusal,
    compare_principal_heads, principal_record_for_tests,
};
use super::*;

fn key(byte: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[byte; 32])
}

fn incept(custody: KeyCustody) -> PrincipalRecord {
    PrincipalRecord::incept(&key(1), custody).unwrap()
}

fn inception(record: &PrincipalRecord) -> &SignedPrincipalInception {
    record.inception.as_ref().unwrap()
}

/// `record` with its inception body changed by `change` and signed again by
/// `signer`.
fn resigned(
    record: &PrincipalRecord,
    signer: &Ed25519SigningKey,
    change: impl FnOnce(&mut PrincipalInceptionBody),
) -> PrincipalRecord {
    let mut body = inception(record).body.clone();
    change(&mut body);
    let mut record = record.clone();
    record.inception = Some(SignedPrincipalInception::sign_body(body, signer).unwrap());
    record
}

fn refusal(record: &PrincipalRecord) -> PrincipalRecordRefusal {
    record.verify().unwrap_err()
}

#[test]
fn inception_digest_golden_vector() {
    // Serialization is `{"schema":...,"principal":...,"subject_public":...,
    // "custody":...}` with no whitespace, after the domain line.
    let body = PrincipalInceptionBody {
        schema: PRINCIPAL_RECORD_INCEPTION_SCHEMA.to_owned(),
        principal: format!("pid:v1:{}", "11".repeat(32)),
        subject_public: "ed25519:cm9vdA==".to_owned(),
        custody: Some(KeyCustody::File),
    };
    assert_eq!(
        body.digest().unwrap(),
        "sha256:6812476080f4897477a694b6f3fe12783a50c78a3b2520d3c9c0e9747e299078"
    );
}

#[test]
fn an_incepted_record_round_trips_and_its_head_is_the_inception_digest() {
    let record = incept(KeyCustody::HardwareStore);
    let text = serde_json::to_string(&record).unwrap();
    assert!(text.contains("\"custody\":\"hardware_store\""));
    let read: PrincipalRecord = serde_json::from_str(&text).unwrap();
    assert_eq!(read, record);
    let verified = read.verify().unwrap();
    assert_eq!(verified.head_seq(), 0);
    let digest = inception(&record).digest().unwrap();
    assert_eq!(verified.head_digest(), digest);
    assert_eq!(verified.inception_digest(), digest);
}

#[test]
fn the_first_event_names_the_inception_digest() {
    let record =
        principal_record_for_tests(&key(1), &[(PrincipalEventKind::AddKey, &key(1), &key(2))]);
    assert_eq!(
        record.events[0].body.previous,
        inception(&record).digest().unwrap()
    );
    record.verify().unwrap();
}

#[test]
fn the_digest_covers_custody() {
    let file = incept(KeyCustody::File);
    // Custody changed without signing again: the root signature no longer
    // covers the body.
    let mut swapped = file.clone();
    swapped.inception.as_mut().unwrap().body.custody = Some(KeyCustody::BrowserNonExtractable);
    assert_eq!(
        refusal(&swapped).code(),
        "principal_record_inception_signature"
    );
    // Signed again, it is a different history: another head, and a fork
    // against the first.
    let browser = incept(KeyCustody::BrowserNonExtractable);
    let (old, new) = (file.verify().unwrap(), browser.verify().unwrap());
    assert_ne!(old.head_digest(), new.head_digest());
    assert_eq!(
        compare_principal_heads(&old, &new),
        PrincipalHeadRelation::Fork { seq: 1 }
    );
    assert_eq!(
        compare_principal_heads(&old, &file.verify().unwrap()),
        PrincipalHeadRelation::Same
    );
}

#[test]
fn a_record_without_an_inception_is_refused_typed() {
    let mut record = incept(KeyCustody::File);
    record.inception = None;
    assert_eq!(refusal(&record), PrincipalRecordRefusal::InceptionMissing);
    assert_eq!(
        refusal(&record).code(),
        "principal_record_inception_missing"
    );
    // Written without the field, it still parses and is refused the same way.
    let text = serde_json::to_string(&record).unwrap();
    assert!(!text.contains("inception"));
    let read: PrincipalRecord = serde_json::from_str(&text).unwrap();
    assert_eq!(refusal(&read).code(), "principal_record_inception_missing");
}

#[test]
fn an_inception_without_custody_is_refused_at_sequence_zero() {
    let record = resigned(&incept(KeyCustody::File), &key(1), |body| {
        body.custody = None;
    });
    assert_eq!(
        refusal(&record),
        PrincipalRecordRefusal::CustodyMissing { seq: 0 }
    );
    assert_eq!(refusal(&record).code(), "principal_record_custody_missing");
}

#[test]
fn an_inception_with_an_unknown_custody_is_refused_at_sequence_zero() {
    let text = serde_json::to_string(&incept(KeyCustody::File))
        .unwrap()
        .replace("\"custody\":\"file\"", "\"custody\":\"paper_wallet\"");
    assert!(text.contains("paper_wallet"));
    let record: PrincipalRecord = serde_json::from_str(&text).unwrap();
    assert_eq!(inception(&record).body.custody, Some(KeyCustody::Unknown));
    assert_eq!(
        refusal(&record),
        PrincipalRecordRefusal::CustodyUnknown { seq: 0 }
    );
    assert_eq!(refusal(&record).code(), "principal_record_custody_unknown");
}

#[test]
fn an_inception_signed_by_another_key_is_refused_typed() {
    let record = resigned(&incept(KeyCustody::File), &key(7), |_| {});
    assert_eq!(refusal(&record), PrincipalRecordRefusal::InceptionSignature);
    assert_eq!(
        refusal(&record).code(),
        "principal_record_inception_signature"
    );
}

#[test]
fn an_inception_naming_another_principal_key_or_schema_is_refused_typed() {
    let base = incept(KeyCustody::File);
    let other = incept_other();
    for record in [
        resigned(&base, &key(1), |body| {
            body.principal = other.principal.clone();
        }),
        resigned(&base, &key(1), |body| {
            body.subject_public = other.root_public.clone();
        }),
        resigned(&base, &key(1), |body| {
            body.schema = "ryeos/principal-record-inception/v0".to_owned();
        }),
    ] {
        assert_eq!(
            refusal(&record).code(),
            "principal_record_inception_malformed"
        );
    }
}

fn incept_other() -> PrincipalRecord {
    PrincipalRecord::incept(&key(7), KeyCustody::File).unwrap()
}

#[test]
fn an_inception_body_with_an_unknown_field_does_not_parse() {
    let text = serde_json::to_string(&incept(KeyCustody::File))
        .unwrap()
        .replace(
            "\"custody\":\"file\"",
            "\"custody\":\"file\",\"label\":\"x\"",
        );
    assert!(serde_json::from_str::<PrincipalRecord>(&text).is_err());
}

#[test]
fn a_first_event_anchored_to_the_solo_id_is_a_broken_chain() {
    let mut record =
        principal_record_for_tests(&key(1), &[(PrincipalEventKind::AddKey, &key(1), &key(2))]);
    let solo = format!(
        "sha256:{}",
        record
            .principal
            .strip_prefix(ryeos_state::principal_id::PRINCIPAL_ID_V1_PREFIX)
            .unwrap()
    );
    let mut body = record.events[0].body.clone();
    body.previous = solo;
    record.events[0] =
        super::super::SignedPrincipalEvent::sign(body, &key(1), Some(&key(2))).unwrap();
    assert_eq!(
        refusal(&record),
        PrincipalRecordRefusal::BrokenChain { seq: 1 }
    );
}

#[test]
fn the_record_inception_schema_is_not_the_solo_id_schema() {
    // The solo id is the digest of another body under its own schema; the
    // record's signed inception never shares that tag.
    assert_ne!(
        PRINCIPAL_RECORD_INCEPTION_SCHEMA,
        ryeos_state::principal_id::PRINCIPAL_INCEPTION_V1_SCHEMA
    );
}
