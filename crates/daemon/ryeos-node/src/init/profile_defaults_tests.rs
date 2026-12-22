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
    for (profile, with, without) in [
        ("standard", "local", "hosted"),
        ("hosted-node", "hosted", "hosted"),
        ("release-authority", "local", "local"),
    ] {
        for (has_host_service, class) in [(true, with), (false, without)] {
            assert_eq!(
                profile_host_class(&source, profile, &shipped_trust(), has_host_service)
                    .unwrap()
                    .0,
                class,
                "{profile} with a host service: {has_host_service}"
            );
        }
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
    let body = strip_host_class(&standard_body());
    let (dir, trust) = planted("bare", &body);
    let error = profile_host_class(dir.path(), "bare", &[trust], true).unwrap_err();
    assert!(
        format!("{error:#}").contains("profile_host_class_missing"),
        "{error:#}"
    );
}

#[test]
fn a_profile_that_names_a_class_it_does_not_declare_is_refused() {
    let body = format!("host_class: edge\n{}", strip_host_class(&standard_body()));
    let (dir, trust) = planted("odd", &body);
    let error = profile_host_class(dir.path(), "odd", &[trust], true).unwrap_err();
    assert!(
        format!("{error:#}").contains("does not declare"),
        "{error:#}"
    );
}

/// `body` with its top-level `host_class` mapping removed.
fn strip_host_class(body: &str) -> String {
    let mut out = Vec::new();
    let mut skipping = false;
    for line in body.lines() {
        if line.starts_with("host_class:") {
            skipping = true;
            continue;
        }
        if skipping && line.starts_with("  ") {
            continue;
        }
        skipping = false;
        out.push(line);
    }
    out.join("\n") + "\n"
}

#[test]
fn a_host_class_rule_with_an_unknown_or_missing_key_is_refused_typed() {
    let missing = format!(
        "host_class:\n  with_host_service: local\n{}",
        strip_host_class(&standard_body())
    );
    let (dir, trust) = planted("half", &missing);
    let error = format!(
        "{:#}",
        profile_host_class(dir.path(), "half", &[trust], true).unwrap_err()
    );
    assert!(error.contains("profile_host_class_rule_missing"), "{error}");
    let unknown = format!(
        "host_class:\n  with_host_service: local\n  without_host_service: hosted\n  on_tuesdays: local\n{}",
        strip_host_class(&standard_body())
    );
    let (dir, trust) = planted("extra", &unknown);
    let error = format!(
        "{:#}",
        profile_host_class(dir.path(), "extra", &[trust], true).unwrap_err()
    );
    assert!(error.contains("profile_host_class_rule_unknown"), "{error}");
}

/// The verified host setup rules of shipped profile `name`, under the trust
/// a fresh init of the repository's tree pins.
fn shipped_setup_rules(name: &str) -> [ryeos_node_runtime::node_policy::host_setup_rules::Rule; 4] {
    let mut publishers = vec![(
        decode_official_publisher_pubkey().unwrap(),
        "ryeos-official".to_owned(),
    )];
    for trust_file in shipped_trust() {
        publishers.push(read_trust_file(&trust_file).unwrap());
    }
    let trust = bootstrap_trust_store(None, &publishers).unwrap();
    let profile =
        load_trusted_init_node_profile(&workspace().join("bundles"), name, &trust).unwrap();
    ryeos_node_runtime::node_policy::host_setup_rules::read_rules(
        profile.host_setup.as_ref().unwrap(),
    )
    .unwrap()
}

#[test]
fn every_shipped_profile_keeps_one_eighth_of_the_node_ceiling_for_the_daemon() {
    use ryeos_node_runtime::node_policy::host_setup_rules::{
        Derivation, MachineFacts, Overrides, Rule, derive,
    };
    struct Planted;
    impl MachineFacts for Planted {
        fn memory_bytes(&self) -> Result<u64> {
            Ok(24 << 30)
        }
        fn process_limit(&self) -> Result<u64> {
            Ok(6000)
        }
    }
    let dir = workspace().join("bundles/.ryeos/node/init/profiles");
    let mut names = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .map(|path| path.file_stem().unwrap().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names.len(), 16, "{names:?}");
    for name in names {
        let rules = shipped_setup_rules(&name);
        assert_eq!(
            rules[2],
            Rule::ShareOfNodeMemory {
                numerator: 1,
                denominator: 8
            },
            "{name}"
        );
        let derived = derive(&rules, &Planted, Overrides::default()).unwrap();
        let ceiling = derived.node_memory_bytes.0;
        assert_eq!(derived.controller_reserve_bytes.0, ceiling / 8, "{name}");
        assert_eq!(
            derived.controller_reserve_bytes.1,
            Derivation::OfNodeMemory {
                field: "controller_reserve",
                ceiling
            },
            "{name}"
        );
    }
}
