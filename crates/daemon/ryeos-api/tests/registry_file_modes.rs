//! The registry pin and the index high-water take their modes from code,
//! never the umask.
//!
//! This binary holds one test because it sets the process-wide umask to 002,
//! the umask of the machine this node is developed on: the pin directory and
//! the high-water directory are 0700 and their files 0600 under it.

use ryeos_api::registry_pin::{
    admit_index, high_water_path, registry_pin_path, write_registry_pin,
};

#[test]
fn registry_files_are_owner_only_under_a_permissive_umask() {
    let previous = lillux::set_process_umask_for_test(0o002);
    let root = tempfile::tempdir().expect("tempdir");
    let mode = |path: &std::path::Path| lillux::permission_mode_for_test(path).expect("mode");
    std::fs::create_dir_all(root.path().join(".ryeos/node")).unwrap();
    std::fs::create_dir_all(root.path().join(".ryeos/state")).unwrap();

    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[7; 32]);
    write_registry_pin(
        root.path(),
        &key,
        "pull-pub",
        "https://registry.example",
        &"ab".repeat(32),
    )
    .expect("write the pin");
    let pin = registry_pin_path(root.path(), "pull-pub").unwrap();
    assert_eq!(mode(pin.parent().unwrap()), 0o700);
    assert_eq!(mode(&pin), 0o600);

    admit_index(root.path(), "pull-pub", 3, &"cd".repeat(32)).expect("admit");
    let water = high_water_path(root.path(), "pull-pub").unwrap();
    assert_eq!(mode(water.parent().unwrap()), 0o700);
    assert_eq!(mode(&water), 0o600);

    // A higher index rewrites the file and keeps the mode.
    admit_index(root.path(), "pull-pub", 4, &"ef".repeat(32)).expect("advance");
    assert_eq!(mode(&water), 0o600);

    lillux::set_process_umask_for_test(previous);
}
