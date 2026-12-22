use super::*;

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .to_path_buf()
}

fn shipped_trust() -> Vec<PathBuf> {
    vec![workspace().join("bundles/.ryeos/PUBLISHER_TRUST.toml")]
}

#[test]
fn each_shipped_profile_names_the_host_class_a_first_init_takes() {
    let source = workspace().join("bundles");
    for (profile, class) in [
        ("standard", "local"),
        ("hosted-node", "hosted"),
        ("member", "hosted"),
    ] {
        assert_eq!(
            profile_host_class(&source, profile, &shipped_trust()).unwrap(),
            class,
            "{profile}"
        );
    }
}

/// A source tree holding `body` as profile `name`, signed by a key whose
/// trust file is returned.
fn planted(name: &str, body: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[41u8; 32]);
    let verifying = key.public_key();
    let trust = ryeos_engine::trust::PublisherTrustDoc {
        public_key: format!(
            "ed25519:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                verifying.raw_bytes()
            )
        ),
        fingerprint: compute_fingerprint(&verifying),
        owner: "test-publisher".to_owned(),
    }
    .to_toml();
    let trust_file = dir.path().join("trust.toml");
    fs::write(&trust_file, trust).unwrap();
    let profiles = dir.path().join(".ryeos/node/init/profiles");
    fs::create_dir_all(&profiles).unwrap();
    fs::write(
        profiles.join(format!("{name}.yaml")),
        lillux::signature::sign_content(body, &key, "#", None),
    )
    .unwrap();
    (dir, trust_file)
}

fn standard_body() -> String {
    let raw =
        fs::read_to_string(workspace().join("bundles/.ryeos/node/init/profiles/standard.yaml"))
            .unwrap();
    lillux::signature::strip_signature_lines(&raw)
}

#[test]
fn a_profile_that_names_no_host_class_is_refused_typed() {
    let body = standard_body().replace("host_class: local\n", "");
    let (dir, trust) = planted("bare", &body);
    let error = profile_host_class(dir.path(), "bare", &[trust]).unwrap_err();
    assert!(
        format!("{error:#}").contains("profile_host_class_missing"),
        "{error:#}"
    );
}

#[test]
fn a_profile_that_names_a_class_it_does_not_declare_is_refused() {
    let body = standard_body().replace("host_class: local\n", "host_class: edge\n");
    let (dir, trust) = planted("odd", &body);
    let error = profile_host_class(dir.path(), "odd", &[trust]).unwrap_err();
    assert!(
        format!("{error:#}").contains("does not declare"),
        "{error:#}"
    );
}
