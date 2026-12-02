use std::collections::HashMap;
use std::io::Read as _;
use std::path::PathBuf;

use super::*;
use base64::Engine as _;
use lillux::crypto::Signer as _;
use ryeos_engine::roots::RuntimeRoot;
use ryeos_node_runtime::identity::sign_node_toml;

struct Node {
    app: tempfile::TempDir,
    identity: NodeIdentity,
    vault_key: VaultSecretKey,
    member: String,
}

impl Node {
    fn root(&self) -> RuntimeRoot {
        RuntimeRoot::new(self.app.path().to_path_buf())
    }

    fn state(&self, relative: &str) -> PathBuf {
        self.app.path().join(ryeos_engine::AI_DIR).join(relative)
    }

    fn write(&self, relative: &str, bytes: &[u8]) {
        let path = self.state(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
}

fn signed_grant(identity: &NodeIdentity, fingerprint: &str) -> String {
    sign_node_toml(
        &format!("fingerprint = \"{fingerprint}\"\nclass = \"member\"\n"),
        identity,
    )
}

/// A node with a key, a public identity, a vault, a live member grant, a
/// revoked grant's tombstone and an operator key; no authoring key.
fn node() -> Node {
    let app = tempfile::tempdir().unwrap();
    let root = RuntimeRoot::new(app.path().to_path_buf());
    let key_path = root.node_signing_key_path();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    let identity = NodeIdentity::create(&key_path).unwrap();
    identity
        .write_public_identity(&ryeos_engine::trust::node_public_identity_path(app.path()))
        .unwrap();

    let vault_key = VaultSecretKey::generate();
    let vault_dir = app.path().join(ryeos_engine::AI_DIR).join("node/vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &vault_key).unwrap();
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &vault_key.public_key())
        .unwrap();
    let store = app.path().join(ryeos_engine::AI_DIR).join(VAULT_STORE);
    std::fs::create_dir_all(store.parent().unwrap()).unwrap();
    crate::vault::write_sealed_secrets(
        &store,
        &vault_key.public_key(),
        &HashMap::from([("EXAMPLE_TOKEN".to_owned(), "value".to_owned())]),
    )
    .unwrap();

    let member = "a".repeat(64);
    let node = Node {
        app,
        identity,
        vault_key,
        member: member.clone(),
    };
    node.write(
        &format!("node/auth/authorized_keys/{member}.toml"),
        signed_grant(&node.identity, &member).as_bytes(),
    );
    let revoked = "b".repeat(64);
    let revoked_grant = signed_grant(&node.identity, &revoked);
    ryeos_node_runtime::grant_revocation::write_tombstone(
        &node.state("node/auth/revoked"),
        &revoked,
        &lillux::sha256_hex(revoked_grant.as_bytes()),
        "fp:operator",
        "test",
        &node.identity,
    )
    .unwrap();
    let operator_key = lillux::crypto::generate_signing_key();
    let operator_path = root.operator_signing_key_path();
    std::fs::create_dir_all(operator_path.parent().unwrap()).unwrap();
    std::fs::write(
        &operator_path,
        lillux::crypto::EncodePrivateKey::to_pkcs8_pem(&operator_key, Default::default())
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    node
}

fn backup_of(node: &Node, recovery: &VaultSecretKey) -> Vec<u8> {
    create_backup(node.app.path(), &node.identity, &recovery.public_key())
        .unwrap()
        .0
}

fn verify(
    bytes: &[u8],
    pinned: Option<&str>,
    recovery: Option<&VaultSecretKey>,
) -> Result<VerifyReport> {
    let staging = tempfile::tempdir().unwrap();
    verify_backup(bytes, pinned, recovery, staging.path())
}

/// Rebuild a backup's tar, letting `edit` change or drop each entry.
fn rewrite(bytes: &[u8], mut edit: impl FnMut(&str, Vec<u8>) -> Option<Vec<u8>>) -> Vec<u8> {
    let mut archive = tar::Archive::new(bytes);
    let mut builder = tar::Builder::new(Vec::new());
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_str().unwrap().to_owned();
        let mut body = Vec::new();
        entry.read_to_end(&mut body).unwrap();
        if let Some(body) = edit(&path, body) {
            append_entry(&mut builder, &path, &body).unwrap();
        }
    }
    builder.into_inner().unwrap()
}

fn error_text<T: std::fmt::Debug>(result: Result<T>) -> String {
    format!("{:#}", result.unwrap_err())
}

#[test]
fn a_backup_verifies_with_and_without_the_recovery_key() {
    let node = node();
    let recovery = VaultSecretKey::generate();
    let backup = backup_of(&node, &recovery);
    let pinned = node.identity.principal_id();

    let full = verify(&backup, Some(&pinned), Some(&recovery)).unwrap();
    assert!(full.node_pinned);
    assert!(full.sealed_files_opened);
    assert_eq!(full.grant_records, 2, "the live grant and the tombstone");
    assert_eq!(full.absent_keys, ["authoring"]);
    assert_eq!(full.sealed_files, 3, "node key, vault key, operator key");

    let public = verify(&backup, Some(node.identity.fingerprint()), None).unwrap();
    assert!(public.node_pinned);
    assert!(!public.sealed_files_opened);
    assert_eq!(public.grant_records, 2);

    let unpinned = verify(&backup, None, None).unwrap();
    assert!(!unpinned.node_pinned, "no pin proves consistency only");
}

#[test]
fn a_backup_holds_no_plaintext_private_key() {
    let node = node();
    let recovery = VaultSecretKey::generate();
    let backup = backup_of(&node, &recovery);
    let contains = |needle: &[u8]| backup.windows(needle.len()).any(|window| window == needle);
    assert!(!contains(b"PRIVATE KEY"));
    assert!(!contains(b"x25519-secret:"));
    let key_texts = [
        std::fs::read_to_string(node.root().node_signing_key_path()).unwrap(),
        std::fs::read_to_string(node.root().operator_signing_key_path()).unwrap(),
        lillux::vault::encode_secret_key(&node.vault_key).to_string(),
    ];
    for text in key_texts {
        for line in text
            .lines()
            .filter(|line| line.len() >= 16 && !line.starts_with("-----"))
        {
            let body = line.trim_start_matches("x25519-secret:");
            assert!(
                !contains(body.as_bytes()),
                "key material appears in the backup"
            );
        }
    }
    let recovery_text = lillux::vault::encode_secret_key(&recovery);
    let recovery_body = recovery_text.trim_start_matches("x25519-secret:");
    assert!(!contains(recovery_body.as_bytes()));
}

#[test]
fn a_tampered_backup_is_refused() {
    let node = node();
    let recovery = VaultSecretKey::generate();
    let backup = backup_of(&node, &recovery);
    let grant = format!("files/node/auth/authorized_keys/{}.toml", node.member);

    let changed = rewrite(&backup, |path, mut body| {
        if path == grant {
            let last = body.len() - 2;
            body[last] ^= 1;
        }
        Some(body)
    });
    assert!(error_text(verify(&changed, None, None)).contains("credential_backup_tampered"));

    let dropped = rewrite(&backup, |path, body| (path != grant).then_some(body));
    assert!(error_text(verify(&dropped, None, None)).contains("credential_backup_tampered"));

    let mut extra = tar::Builder::new(Vec::new());
    let mut archive = tar::Archive::new(backup.as_slice());
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_str().unwrap().to_owned();
        let mut body = Vec::new();
        entry.read_to_end(&mut body).unwrap();
        append_entry(&mut extra, &path, &body).unwrap();
    }
    append_entry(&mut extra, "files/node/auth/authorized_keys/x.toml", b"x").unwrap();
    let extra = extra.into_inner().unwrap();
    assert!(error_text(verify(&extra, None, None)).contains("credential_backup_tampered"));
}

#[test]
fn a_manifest_signed_by_another_key_is_refused() {
    let node = node();
    let recovery = VaultSecretKey::generate();
    let backup = backup_of(&node, &recovery);
    let keys = tempfile::tempdir().unwrap();
    let other = NodeIdentity::create(&keys.path().join("other.pem")).unwrap();
    let forged = rewrite(&backup, |path, body| {
        if path != MANIFEST_ENTRY {
            return Some(body);
        }
        let mut manifest: BackupManifest = serde_json::from_slice(&body).unwrap();
        let signature: Signature = other.signing_key().sign(&manifest.payload().unwrap());
        manifest.signature = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        Some(serde_json::to_vec(&manifest).unwrap())
    });
    assert!(error_text(verify(&forged, None, None)).contains("credential_backup_signature"));
}

#[test]
fn a_pin_or_recovery_key_that_does_not_match_is_refused() {
    let node = node();
    let recovery = VaultSecretKey::generate();
    let backup = backup_of(&node, &recovery);
    let wrong_pin = format!("fp:{}", "c".repeat(64));
    assert!(
        error_text(verify(&backup, Some(&wrong_pin), None))
            .contains("credential_backup_pin_mismatch")
    );
    let other_recovery = VaultSecretKey::generate();
    assert!(
        error_text(verify(
            &backup,
            Some(node.identity.fingerprint()),
            Some(&other_recovery)
        ))
        .contains("credential_backup_recipient_mismatch")
    );
}

#[test]
fn a_grant_record_signed_by_another_key_is_refused() {
    let node = node();
    let keys = tempfile::tempdir().unwrap();
    let other = NodeIdentity::create(&keys.path().join("other.pem")).unwrap();
    let stranger = "d".repeat(64);
    node.write(
        &format!("node/auth/authorized_keys/{stranger}.toml"),
        signed_grant(&other, &stranger).as_bytes(),
    );
    let backup = backup_of(&node, &VaultSecretKey::generate());
    assert!(error_text(verify(&backup, None, None)).contains("credential_backup_record_invalid"));
}

#[test]
fn a_sealed_node_key_that_is_not_the_node_is_refused() {
    let node = node();
    let keys = tempfile::tempdir().unwrap();
    let impostor = NodeIdentity::create(&keys.path().join("impostor.pem")).unwrap();
    // The impostor signs and publishes the identity; the key home still holds
    // the real node's key, so the sealed key is not the node the backup names.
    std::fs::remove_file(ryeos_engine::trust::node_public_identity_path(
        node.app.path(),
    ))
    .unwrap();
    impostor
        .write_public_identity(&ryeos_engine::trust::node_public_identity_path(
            node.app.path(),
        ))
        .unwrap();
    std::fs::remove_dir_all(node.state("node/auth")).unwrap();
    let recovery = VaultSecretKey::generate();
    let backup = create_backup(node.app.path(), &impostor, &recovery.public_key())
        .unwrap()
        .0;
    verify(&backup, Some(impostor.fingerprint()), None).unwrap();
    assert!(
        error_text(verify(
            &backup,
            Some(impostor.fingerprint()),
            Some(&recovery)
        ))
        .contains("credential_backup_key_mismatch")
    );
}

#[test]
fn private_key_text_outside_a_key_home_refuses_the_backup() {
    let node = node();
    node.write(
        "node/trust/stray.pem",
        b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    );
    let error = error_text(create_backup(
        node.app.path(),
        &node.identity,
        &VaultSecretKey::generate().public_key(),
    ));
    assert!(
        error.contains("credential_backup_plain_private_key"),
        "{error}"
    );
}

#[test]
fn rename_temporaries_are_not_carried() {
    let node = node();
    node.write("node/auth/authorized_keys/.half-written.tmp.1.1", b"torn");
    let backup = backup_of(&node, &VaultSecretKey::generate());
    let parsed = parse_backup(&backup).unwrap();
    assert!(
        parsed
            .manifest
            .files
            .iter()
            .all(|file| !file.path.contains("half-written"))
    );
    verify(&backup, None, None).unwrap();
}

fn export_of(node: &Node) -> Result<Vec<u8>> {
    let staging = tempfile::tempdir().unwrap();
    create_revocation_export(node.app.path(), &node.identity, staging.path())
        .map(|(bytes, _)| bytes)
}

#[test]
fn a_revocation_export_carries_revocations_and_no_grant_or_key() {
    let node = node();
    let export = export_of(&node).unwrap();
    let parsed = parse_backup(&export).unwrap();
    assert_eq!(parsed.manifest.kind, REVOCATION_EXPORT_KIND);
    let paths: Vec<&str> = parsed
        .manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert!(
        paths
            .iter()
            .any(|path| path.starts_with("node/auth/revoked/"))
    );
    assert!(
        paths
            .iter()
            .all(|path| !path.starts_with("node/auth/authorized_keys/"))
    );
    assert!(
        parsed
            .manifest
            .files
            .iter()
            .all(|file| file.form == FileForm::Plain)
    );
    let contains = |needle: &[u8]| export.windows(needle.len()).any(|window| window == needle);
    assert!(!contains(b"PRIVATE KEY") && !contains(b"x25519-secret:"));
    let report = verify(&export, Some(node.identity.fingerprint()), None).unwrap();
    assert_eq!(report.kind, REVOCATION_EXPORT_KIND);
    assert_eq!(report.grant_records, 1, "the tombstone");
    assert!(
        error_text(verify(
            &export,
            Some(node.identity.fingerprint()),
            Some(&VaultSecretKey::generate())
        ))
        .contains("credential_backup_recipient_mismatch")
    );
}

#[test]
fn a_revocation_export_taken_during_revocations_always_verifies() {
    let node = node();
    let revoked_dir = node.state("node/auth/revoked");
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for index in 0..40u32 {
                let fingerprint = lillux::sha256_hex(format!("member-{index}").as_bytes());
                let grant = signed_grant(&node.identity, &fingerprint);
                ryeos_node_runtime::grant_revocation::write_tombstone(
                    &revoked_dir,
                    &fingerprint,
                    &lillux::sha256_hex(grant.as_bytes()),
                    "fp:operator",
                    "concurrent",
                    &node.identity,
                )
                .unwrap();
            }
        });
        let mut previous = 0;
        while !writer.is_finished() {
            let export = export_of(&node).unwrap();
            let report = verify(&export, Some(node.identity.fingerprint()), None).unwrap();
            assert!(report.grant_records >= previous, "an export never shrinks");
            previous = report.grant_records;
        }
    });
    let report = verify(
        &export_of(&node).unwrap(),
        Some(node.identity.fingerprint()),
        None,
    )
    .unwrap();
    assert_eq!(report.grant_records, 41);
}
