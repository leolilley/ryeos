use super::*;
use crate::credential_backup::{BACKUP_KIND, BACKUP_SCHEMA, BackupManifest};

fn parsed(kind: &str, files: &[(&str, &str)]) -> ParsedBackup {
    ParsedBackup {
        manifest: BackupManifest {
            schema: BACKUP_SCHEMA,
            kind: kind.to_owned(),
            source_node: "fp:node".to_owned(),
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            recovery_recipient: String::new(),
            files: Vec::new(),
            absent_keys: Vec::new(),
            signature: String::new(),
        },
        files: files
            .iter()
            .map(|(path, bytes)| ((*path).to_owned(), bytes.as_bytes().to_vec()))
            .collect(),
    }
}

fn set(files: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
    files
        .iter()
        .map(|(path, bytes)| ((*path).to_owned(), bytes.as_bytes().to_vec()))
        .collect()
}

fn key() -> VerifyingKey {
    lillux::crypto::generate_signing_key().verifying_key()
}

fn plan(
    backup: &ParsedBackup,
    exports: &[ParsedBackup],
    target: &BTreeMap<String, Vec<u8>>,
) -> Result<RestorePlan> {
    let opened = BTreeMap::new();
    let node_key = key();
    plan_restore(&RestoreSources {
        backup,
        opened: &opened,
        exports,
        target,
        node_key: &node_key,
    })
}

fn paths(plan: &RestorePlan) -> Vec<&str> {
    plan.files.iter().map(|(path, _)| path.as_str()).collect()
}

fn tombstone(grant: &str) -> String {
    format!(
        "node/auth/revoked/{}.toml",
        lillux::sha256_hex(grant.as_bytes())
    )
}

#[test]
fn a_restore_adds_and_revokes_and_never_un_issues() {
    let revoked_later = "grant a";
    let revoked_before = "grant b";
    let live = "grant c";
    let issued_later = "grant d";
    let backup = parsed(
        BACKUP_KIND,
        &[
            ("node/auth/authorized_keys/a.toml", revoked_later),
            ("node/auth/authorized_keys/b.toml", revoked_before),
            ("node/auth/authorized_keys/c.toml", live),
            (tombstone(revoked_before).as_str(), "tombstone b"),
        ],
    );
    // The target revoked `a` after the backup was taken and issued `d`.
    let target = set(&[
        (tombstone(revoked_later).as_str(), "tombstone a"),
        ("node/auth/authorized_keys/d.toml", issued_later),
    ]);
    let plan = plan(&backup, &[], &target).unwrap();
    let written = paths(&plan);
    assert!(written.contains(&"node/auth/authorized_keys/c.toml"));
    assert!(written.contains(&"node/auth/authorized_keys/d.toml"));
    assert!(!written.contains(&"node/auth/authorized_keys/a.toml"));
    assert!(!written.contains(&"node/auth/authorized_keys/b.toml"));
    assert!(written.contains(&tombstone(revoked_later).as_str()));
    assert!(written.contains(&tombstone(revoked_before).as_str()));
    assert_eq!(
        plan.summary.tombstoned_grants,
        [
            "node/auth/authorized_keys/a.toml",
            "node/auth/authorized_keys/b.toml"
        ]
    );
    assert_eq!(
        plan.summary.restored_grants,
        ["node/auth/authorized_keys/c.toml"]
    );
}

#[test]
fn a_target_grant_is_kept_over_the_backups() {
    let backup = parsed(
        BACKUP_KIND,
        &[("node/auth/authorized_keys/a.toml", "older")],
    );
    let target = set(&[("node/auth/authorized_keys/a.toml", "newer")]);
    let plan = plan(&backup, &[], &target).unwrap();
    let (_, bytes) = plan
        .files
        .iter()
        .find(|(path, _)| path == "node/auth/authorized_keys/a.toml")
        .unwrap();
    assert_eq!(bytes.as_slice(), b"newer");
    assert_eq!(
        plan.summary.kept_target_grants,
        ["node/auth/authorized_keys/a.toml"]
    );
}

#[test]
fn an_exports_tombstone_keeps_a_grant_revoked_after_the_backup_revoked() {
    let grant = "grant e";
    let backup = parsed(BACKUP_KIND, &[("node/auth/authorized_keys/e.toml", grant)]);
    let export = parsed(
        crate::credential_backup::REVOCATION_EXPORT_KIND,
        &[(tombstone(grant).as_str(), "tombstone e")],
    );
    let plan = plan(&backup, &[export], &BTreeMap::new()).unwrap();
    assert!(!paths(&plan).contains(&"node/auth/authorized_keys/e.toml"));
    assert!(paths(&plan).contains(&tombstone(grant).as_str()));
}

#[test]
fn spent_grant_uses_are_the_union_of_every_source() {
    let backup = parsed(
        BACKUP_KIND,
        &[("node/auth/grant-uses/g/one.toml", "use one")],
    );
    let export = parsed(
        crate::credential_backup::REVOCATION_EXPORT_KIND,
        &[("node/auth/grant-uses/g/two.toml", "use two")],
    );
    let target = set(&[("node/auth/grant-uses/g/three.toml", "use three")]);
    let plan = plan(&backup, &[export], &target).unwrap();
    for name in ["one", "two", "three"] {
        let path = format!("node/auth/grant-uses/g/{name}.toml");
        assert!(paths(&plan).contains(&path.as_str()), "{path}");
    }
}

fn event(sequence: u64, digest: &str) -> String {
    format!("node/trust/events/{sequence:08}-{digest}.yaml")
}

#[test]
fn the_longest_signer_chain_wins_and_a_fork_refuses() {
    let (one, two) = (event(1, "aa"), event(2, "bb"));
    let backup = parsed(
        BACKUP_KIND,
        &[
            (one.as_str(), "event 1"),
            (two.as_str(), "event 2"),
            ("node/trust/signers/s.yaml", "record at 2"),
        ],
    );
    let target = set(&[
        (one.as_str(), "event 1"),
        ("node/trust/signers/s.yaml", "record at 1"),
    ]);
    let plan = plan(&backup, &[], &target).unwrap();
    assert_eq!(plan.summary.signer_chain.source, "backup");
    assert_eq!(plan.summary.signer_chain.entries, 2);
    let (_, record) = plan
        .files
        .iter()
        .find(|(path, _)| path == "node/trust/signers/s.yaml")
        .unwrap();
    assert_eq!(record.as_slice(), b"record at 2");

    let forked = set(&[(event(1, "cc").as_str(), "another event 1")]);
    let error = super::plan_restore(&RestoreSources {
        backup: &backup,
        opened: &BTreeMap::new(),
        exports: &[],
        target: &forked,
        node_key: &key(),
    })
    .err()
    .unwrap();
    assert!(
        format!("{error:#}").contains("restore_signer_chain_fork"),
        "{error:#}"
    );
}

fn receipt(sequence: u64) -> String {
    format!("state/offline-operations/ledger/{sequence:020}.json")
}

#[test]
fn the_longest_offline_ledger_wins_and_a_fork_refuses() {
    let backup = parsed(
        BACKUP_KIND,
        &[(receipt(1).as_str(), "r1"), (receipt(2).as_str(), "r2")],
    );
    let target = set(&[
        (receipt(1).as_str(), "r1"),
        (receipt(2).as_str(), "r2"),
        (receipt(3).as_str(), "r3"),
    ]);
    let plan = plan(&backup, &[], &target).unwrap();
    assert_eq!(plan.summary.offline_ledger.source, "target");
    assert_eq!(plan.summary.offline_ledger.entries, 3);

    let forked = set(&[
        (receipt(1).as_str(), "r1"),
        (receipt(2).as_str(), "another r2"),
    ]);
    let error = super::plan_restore(&RestoreSources {
        backup: &backup,
        opened: &BTreeMap::new(),
        exports: &[],
        target: &forked,
        node_key: &key(),
    })
    .err()
    .unwrap();
    assert!(
        format!("{error:#}").contains("restore_ledger_fork"),
        "{error:#}"
    );
}

#[test]
fn ledgers_and_revocations_are_written_before_any_grant() {
    let grant = "grant f";
    let backup = parsed(
        BACKUP_KIND,
        &[
            ("node/auth/authorized_keys/f.toml", grant),
            (receipt(1).as_str(), "r1"),
            ("node/auth/grant-uses/g/one.toml", "use"),
            ("node/auth/revoked/0000.toml", "some tombstone"),
        ],
    );
    let plan = plan(&backup, &[], &BTreeMap::new()).unwrap();
    let position = |wanted: &str| {
        paths(&plan)
            .iter()
            .position(|path| *path == wanted)
            .unwrap()
    };
    let grant_at = position("node/auth/authorized_keys/f.toml");
    assert!(position(&receipt(1)) < grant_at);
    assert!(position("node/auth/grant-uses/g/one.toml") < grant_at);
    assert!(position("node/auth/revoked/0000.toml") < grant_at);
}

#[test]
fn the_vault_comes_from_one_source() {
    let backup_with_vault = parsed(
        BACKUP_KIND,
        &[
            ("node/vault/public_key.pem", "backup public"),
            ("state/secrets/store.enc", "backup store"),
        ],
    );
    let opened = BTreeMap::from([(
        "node/vault/private_key.pem".to_owned(),
        Zeroizing::new(b"backup secret".to_vec()),
    )]);
    let target = set(&[
        ("node/vault/private_key.pem", "target secret"),
        ("node/vault/public_key.pem", "target public"),
        ("state/secrets/store.enc", "target store"),
    ]);
    let node_key = key();
    let restored = plan_restore(&RestoreSources {
        backup: &backup_with_vault,
        opened: &opened,
        exports: &[],
        target: &target,
        node_key: &node_key,
    })
    .unwrap();
    let file = |plan: &RestorePlan, wanted: &str| {
        plan.files
            .iter()
            .find(|(path, _)| path == wanted)
            .map(|(_, bytes)| bytes.to_vec())
    };
    assert_eq!(
        file(&restored, "node/vault/private_key.pem").unwrap(),
        b"backup secret"
    );
    assert_eq!(
        file(&restored, "state/secrets/store.enc").unwrap(),
        b"backup store"
    );

    // A backup with no vault key leaves the target's vault whole.
    let backup_without_vault = parsed(BACKUP_KIND, &[]);
    let kept = plan(&backup_without_vault, &[], &target).unwrap();
    assert_eq!(
        file(&kept, "node/vault/private_key.pem").unwrap(),
        b"target secret"
    );
    assert_eq!(
        file(&kept, "state/secrets/store.enc").unwrap(),
        b"target store"
    );
}
