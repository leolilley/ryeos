use std::path::Path;
use std::sync::{Arc, Barrier};

use lillux::crypto::Ed25519SigningKey;

use super::*;

fn node_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[7; 32])
}

fn app_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(root.path().join(".ryeos/node")).unwrap();
    std::fs::create_dir_all(root.path().join(".ryeos/state")).unwrap();
    root
}

const FP: &str = "ab";
fn fingerprint() -> String {
    FP.repeat(32)
}

fn digest(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn entries_in(root: &Path) -> Vec<std::path::PathBuf> {
    walk(root)
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(walk(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[test]
fn a_traversal_or_malformed_name_is_refused_before_it_forms_a_path() {
    let root = app_root();
    let bad_long = "a".repeat(MAX_REGISTRY_NAME_BYTES + 1);
    for name in [
        "../x", "..", ".", ".hidden", "a/b", "a\\b", "", "a b", "a\0b", &bad_long,
    ] {
        assert_eq!(
            validate_registry_name(name),
            Err(RegistryError::NameInvalid),
            "{name:?}"
        );
        assert_eq!(
            registry_pin_path(root.path(), name),
            Err(RegistryError::NameInvalid)
        );
        assert_eq!(
            high_water_path(root.path(), name),
            Err(RegistryError::NameInvalid)
        );
        assert_eq!(
            load_registry_pin_under(root.path(), name, &node_key().public_key()),
            Err(RegistryError::NameInvalid)
        );
        assert_eq!(
            write_registry_pin(
                root.path(),
                &node_key(),
                name,
                "https://r.example",
                &fingerprint()
            ),
            Err(RegistryError::NameInvalid)
        );
        assert_eq!(
            admit_index(root.path(), name, 1, &digest(1)),
            Err(RegistryError::NameInvalid)
        );
    }
    // Nothing was written anywhere.
    assert!(entries_in(root.path()).is_empty());
    for name in ["pull-pub", "a.b_c-1", &"a".repeat(MAX_REGISTRY_NAME_BYTES)] {
        validate_registry_name(name).unwrap();
    }
}

#[test]
fn a_pin_round_trips_and_an_absent_one_is_not_pinned() {
    let root = app_root();
    let key = node_key().public_key();
    assert_eq!(
        load_registry_pin_under(root.path(), "pull-pub", &key)
            .unwrap_err()
            .code(),
        "registry_not_pinned"
    );
    write_registry_pin(
        root.path(),
        &node_key(),
        "pull-pub",
        "https://registry.example",
        &format!("fp:{}", fingerprint()),
    )
    .unwrap();
    let pin = load_registry_pin_under(root.path(), "pull-pub", &key).unwrap();
    assert_eq!(
        pin,
        RegistryPin {
            name: "pull-pub".to_owned(),
            url: "https://registry.example".to_owned(),
            node_fingerprint: fingerprint(),
        }
    );
}

#[test]
fn the_pins_are_listed_and_a_name_form_pull_takes_the_only_one() {
    let root = app_root();
    let key = node_key().public_key();
    let empty = list_registry_pins_under(root.path(), &key).unwrap();
    assert_eq!(empty, RegistryPinsReport::default());
    let error = choose_registry_in(&empty, None).unwrap_err();
    assert_eq!(error.code(), "registry_choice_required");
    assert!(
        error.to_string().contains("no registry is pinned"),
        "{error}"
    );

    for name in ["pull-pub", "mirror"] {
        write_registry_pin(
            root.path(),
            &node_key(),
            name,
            "https://registry.example",
            &fingerprint(),
        )
        .unwrap();
    }
    let both = list_registry_pins_under(root.path(), &key).unwrap();
    assert_eq!(both.names(), ["mirror", "pull-pub"]);
    assert!(both.invalid.is_empty());
    let error = choose_registry_in(&both, None).unwrap_err();
    assert_eq!(error.code(), "registry_choice_required");
    assert!(error.to_string().contains("mirror, pull-pub"), "{error}");
    assert_eq!(choose_registry_in(&both, Some("mirror")).unwrap(), "mirror");
    assert_eq!(
        choose_registry_in(&both, Some("../x")).unwrap_err().code(),
        "registry_name_invalid"
    );

    assert!(remove_registry_pin(root.path(), "mirror").unwrap());
    let one = list_registry_pins_under(root.path(), &key).unwrap();
    assert_eq!(choose_registry_in(&one, None).unwrap(), "pull-pub");

    // A record that does not verify, or a file that is not a pin, is listed
    // as invalid and stops an unnamed choice.
    let dir = registry_pins_dir(root.path());
    std::fs::write(dir.join("notes.txt"), "x").unwrap();
    std::fs::write(dir.join("forged.yaml"), "schema: x").unwrap();
    let mixed = list_registry_pins_under(root.path(), &key).unwrap();
    assert_eq!(mixed.pins.len(), 1);
    let invalid: Vec<(&str, &str)> = mixed
        .invalid
        .iter()
        .map(|entry| (entry.name.as_str(), entry.error.code()))
        .collect();
    assert_eq!(
        invalid,
        [
            ("forged", "registry_pin_invalid"),
            ("notes.txt", "registry_name_invalid")
        ]
    );
    let error = choose_registry_in(&mixed, None).unwrap_err();
    assert_eq!(error.code(), "registry_choice_required");
}

#[test]
fn a_tampered_wrongly_signed_or_misnamed_pin_is_refused() {
    let root = app_root();
    let key = node_key().public_key();
    let path = write_registry_pin(
        root.path(),
        &node_key(),
        "pull-pub",
        "https://registry.example",
        &fingerprint(),
    )
    .unwrap();
    let original = std::fs::read_to_string(&path).unwrap();

    std::fs::write(&path, original.replace("registry.example", "evil.example")).unwrap();
    let error = load_registry_pin_under(root.path(), "pull-pub", &key).unwrap_err();
    assert_eq!(error.code(), "registry_pin_invalid", "{error}");

    std::fs::write(&path, original.replace("# ryeos:signed:", "# note:")).unwrap();
    let error = load_registry_pin_under(root.path(), "pull-pub", &key).unwrap_err();
    assert_eq!(error.code(), "registry_pin_invalid", "{error}");

    // Signed by this node, but under another file name.
    std::fs::write(&path, &original).unwrap();
    std::fs::copy(&path, path.with_file_name("other.yaml")).unwrap();
    let error = load_registry_pin_under(root.path(), "other", &key).unwrap_err();
    assert_eq!(error.code(), "registry_pin_invalid", "{error}");

    // A record another key signed.
    let stranger = Ed25519SigningKey::from_seed(&[9; 32]);
    let error =
        load_registry_pin_under(root.path(), "pull-pub", &stranger.public_key()).unwrap_err();
    assert_eq!(error.code(), "registry_pin_invalid", "{error}");

    std::fs::write(&path, &original).unwrap();
    load_registry_pin_under(root.path(), "pull-pub", &key).unwrap();
}

#[test]
fn a_pin_with_an_unusable_url_or_fingerprint_is_refused_at_write() {
    let root = app_root();
    for url in [
        "http://registry.example",
        "https://registry.example/sub",
        "https://u:p@registry.example",
        "https://registry.example/?q=1",
        "not a url",
    ] {
        let error =
            write_registry_pin(root.path(), &node_key(), "r", url, &fingerprint()).unwrap_err();
        assert_eq!(error.code(), "registry_pin_input_invalid", "{url}");
    }
    let error = write_registry_pin(root.path(), &node_key(), "r", "https://r.example", "fp:zz")
        .unwrap_err();
    assert_eq!(error.code(), "registry_pin_input_invalid");
    assert!(entries_in(root.path()).is_empty());
}

#[test]
fn the_high_water_accepts_higher_and_equal_and_refuses_lower_and_forked() {
    let root = app_root();
    let app = root.path();
    let path = high_water_path(app, "r").unwrap();

    assert_eq!(
        admit_index(app, "r", 5, &digest(1)).unwrap(),
        Admission::Advanced
    );
    let stored = std::fs::read(&path).unwrap();
    assert_eq!(
        admit_index(app, "r", 5, &digest(1)).unwrap(),
        Admission::Unchanged
    );
    assert_eq!(std::fs::read(&path).unwrap(), stored);

    let error = admit_index(app, "r", 4, &digest(2)).unwrap_err();
    assert_eq!(error.code(), "index_rollback_refused");
    assert_eq!(std::fs::read(&path).unwrap(), stored);

    let error = admit_index(app, "r", 5, &digest(2)).unwrap_err();
    assert_eq!(error.code(), "index_equivocation_refused");
    let message = error.to_string();
    assert!(message.contains("sequence 5"), "{message}");
    assert!(message.contains(&digest(1)), "{message}");
    assert!(message.contains(&digest(2)), "{message}");
    assert_eq!(std::fs::read(&path).unwrap(), stored);

    assert_eq!(
        admit_index(app, "r", 6, &digest(3)).unwrap(),
        Admission::Advanced
    );
    assert_ne!(std::fs::read(&path).unwrap(), stored);

    // Another registry has its own high-water.
    assert_eq!(
        admit_index(app, "other", 1, &digest(4)).unwrap(),
        Admission::Advanced
    );
}

#[test]
fn an_unreadable_high_water_is_refused_and_never_reset() {
    let root = app_root();
    let app = root.path();
    admit_index(app, "r", 5, &digest(1)).unwrap();
    let path = high_water_path(app, "r").unwrap();
    std::fs::write(&path, b"not json").unwrap();
    let error = admit_index(app, "r", 9, &digest(2)).unwrap_err();
    assert_eq!(error.code(), "index_high_water_unreadable");
    assert_eq!(std::fs::read(&path).unwrap(), b"not json");
}

#[test]
fn racing_indexes_on_one_registry_lose_no_update() {
    // Two different entry sets at one sequence: exactly one is accepted, the
    // other is an equivocation, and the file names the winner.
    for round in 0..20 {
        let root = app_root();
        let app = Arc::new(root.path().to_path_buf());
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = [1_u8, 2]
            .into_iter()
            .map(|byte| {
                let (app, barrier) = (app.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    (byte, admit_index(&app, "r", 7, &digest(byte)))
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let accepted: Vec<_> = results.iter().filter(|(_, r)| r.is_ok()).collect();
        assert_eq!(accepted.len(), 1, "round {round}: {results:?}");
        let refused: Vec<_> = results.iter().filter(|(_, r)| r.is_err()).collect();
        assert_eq!(
            refused[0].1.as_ref().unwrap_err().code(),
            "index_equivocation_refused"
        );
        let stored = std::fs::read_to_string(high_water_path(&app, "r").unwrap()).unwrap();
        assert!(stored.contains(&digest(accepted[0].0)), "{stored}");
    }

    // Many ascending sequences at once: the high-water ends at the highest.
    let root = app_root();
    let app = Arc::new(root.path().to_path_buf());
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (1_u8..=8)
        .map(|n| {
            let (app, barrier) = (app.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                admit_index(&app, "r", u64::from(n), &digest(n))
            })
        })
        .collect();
    for handle in handles {
        match handle.join().unwrap() {
            Ok(_) => {}
            Err(error) => assert_eq!(error.code(), "index_rollback_refused"),
        }
    }
    let stored = std::fs::read_to_string(high_water_path(&app, "r").unwrap()).unwrap();
    assert!(
        stored.contains(&digest(8)) && stored.contains("\"sequence\":8"),
        "{stored}"
    );
}

fn node_identity(root: &Path) -> ryeos_node_runtime::identity::NodeIdentity {
    std::fs::create_dir_all(root.join(".ryeos/node/identity")).unwrap();
    ryeos_node_runtime::identity::NodeIdentity::create(
        &root.join(".ryeos/node/identity/private_key.pem"),
    )
    .unwrap()
}

#[test]
fn the_registry_pin_operation_writes_a_record_the_pull_reads_and_unpin_removes_it() {
    let root = app_root();
    let identity = node_identity(root.path());
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(root.path()),
    )
    .unwrap();
    let receipt = apply_registry_pin(ryeos_node::offline_operation::RegistryPinWrite {
        app_root: root.path(),
        state_lock: &lock,
        node: &identity,
        name: "pull-pub",
        url: "http://127.0.0.1:7461",
        node_fingerprint: &format!("fp:{}", fingerprint()),
    })
    .unwrap();
    assert_eq!(receipt["registry"], "pull-pub");
    assert_eq!(receipt["node_fingerprint"], fingerprint());
    // The test volume holds the node's private key only, so the record is
    // verified under that identity's key directly.
    let pin = load_registry_pin_under(root.path(), "pull-pub", identity.verifying_key()).unwrap();
    assert_eq!(pin.url, "http://127.0.0.1:7461");
    assert_eq!(pin.node_fingerprint, fingerprint());

    let unpin = |name: &str| {
        apply_registry_unpin(ryeos_node::offline_operation::RegistryUnpin {
            app_root: root.path(),
            state_lock: &lock,
            name,
        })
        .unwrap()
    };
    assert_eq!(unpin("pull-pub")["removed"], true);
    assert_eq!(
        load_registry_pin_under(root.path(), "pull-pub", identity.verifying_key())
            .unwrap_err()
            .code(),
        "registry_not_pinned"
    );
    // A repeated removal converges: nothing to remove, no error.
    assert_eq!(unpin("pull-pub")["removed"], false);
}

#[test]
fn the_registry_operations_refuse_a_traversal_name_before_any_path() {
    use ryeos_node::offline_operation::handlers::{RegistryPinArguments, RegistryUnpinArguments};
    for name in [
        "../x",
        ".hidden",
        "a/b",
        "",
        &"a".repeat(MAX_REGISTRY_NAME_BYTES + 1),
    ] {
        let pin = RegistryPinArguments {
            name: name.to_owned(),
            url: "http://127.0.0.1:7461".to_owned(),
            node_fingerprint: fingerprint(),
        };
        assert!(pin.validate().is_err(), "{name:?}");
        let unpin = RegistryUnpinArguments {
            name: name.to_owned(),
        };
        assert!(unpin.validate().is_err(), "{name:?}");
        assert_eq!(
            validate_registry_name(name),
            Err(RegistryError::NameInvalid),
            "{name:?}"
        );
    }
    let bad_key = RegistryPinArguments {
        name: "pull-pub".to_owned(),
        url: "http://127.0.0.1:7461".to_owned(),
        node_fingerprint: "fp:abc".to_owned(),
    };
    assert!(bad_key.validate().is_err());
}

#[test]
fn an_uppercase_node_fingerprint_is_refused_with_the_lowercased_fix() {
    let root = app_root();
    let lower = fingerprint();
    let upper = lower.to_ascii_uppercase();
    for typed in [upper.clone(), format!("fp:{upper}")] {
        let error = write_registry_pin(
            root.path(),
            &node_key(),
            "main",
            "https://r.example",
            &typed,
        )
        .unwrap_err();
        assert_eq!(error.code(), "registry_pin_input_invalid");
        let RegistryError::PinInputInvalid(message) = error else {
            panic!("expected an input refusal");
        };
        assert!(message.contains("64 lowercase hex"), "{message}");
        assert!(message.contains("did you mean `"), "{message}");
        assert!(message.contains(&lower), "{message}");
    }
    assert!(check_fingerprint(&upper, None).is_err());
}

#[test]
fn checking_an_index_judges_as_admitting_does_and_writes_nothing() {
    let root = app_root();
    let app = root.path();
    let path = high_water_path(app, "r").unwrap();

    // No high-water yet: a first index would advance it, and no file appears.
    assert_eq!(
        check_index(app, "r", 5, &digest(1)).unwrap(),
        Admission::Advanced
    );
    assert!(!path.exists());

    admit_index(app, "r", 5, &digest(1)).unwrap();
    let stored = std::fs::read(&path).unwrap();
    assert_eq!(
        check_index(app, "r", 5, &digest(1)).unwrap(),
        Admission::Unchanged
    );
    assert_eq!(
        check_index(app, "r", 6, &digest(2)).unwrap(),
        Admission::Advanced
    );
    assert_eq!(
        check_index(app, "r", 4, &digest(2)).unwrap_err().code(),
        "index_rollback_refused"
    );
    assert_eq!(
        check_index(app, "r", 5, &digest(2)).unwrap_err().code(),
        "index_equivocation_refused"
    );
    assert_eq!(std::fs::read(&path).unwrap(), stored);
}
