use std::ffi::OsStr;

use ryeos_external_execution::guest_import_authorization::{
    GuestOwnerRuntimeProfile, ObservedGuestRuntime,
};
use ryeos_external_execution::guest_owner_start::GuestOwnerNotMeasured;
use ryeos_external_execution::guest_runtime_product::{OWNER_NAME, produce_guest_owner_runtime};

use super::owner::owner_request;

struct Product {
    _parent: tempfile::TempDir,
    root: lillux::PinnedDirectory,
    manifest_hash: String,
}

fn product() -> Product {
    let source = tempfile::tempdir().unwrap();
    let parent = tempfile::tempdir().unwrap();
    std::fs::write(source.path().join("owner"), b"owner-fixture").unwrap();
    let source = lillux::PinnedDirectory::open(source.path())
        .unwrap()
        .unwrap();
    let project = lillux::PinnedDirectory::open(parent.path())
        .unwrap()
        .unwrap();
    project.set_mode(0o700).unwrap();
    let file = source
        .open_pinned_regular(OsStr::new("owner"), false)
        .unwrap()
        .unwrap();
    file.set_mode(0o755).unwrap();
    let profile = GuestOwnerRuntimeProfile {
        schema: 2,
        account: lillux::GuestRuntimeAccount::Unix {
            uid: 65534,
            gid: 65534,
        },
        private_source_max_bytes: 32 * 1024 * 1024,
        private_source_max_inodes: 1024,
        owner_timeout_seconds: 600,
    };
    let product = produce_guest_owner_runtime(
        &project,
        OsStr::new("runtime"),
        &file.inherited_descriptor_authority().unwrap(),
        13,
        &lillux::sha256_hex(b"owner-fixture"),
        &profile,
    )
    .unwrap();
    let manifest_hash = product.manifest_hash().to_owned();
    let root = product.root().try_clone().unwrap();
    Product {
        _parent: parent,
        root,
        manifest_hash,
    }
}

fn owner_path(product: &Product) -> std::path::PathBuf {
    product._parent.path().join("runtime/bin").join(OWNER_NAME)
}

/// Replace the installed owner's bytes as an attacker with the account's own
/// rights would: make it writable first, then overwrite it.
fn plant(product: &Product, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt as _;

    let path = owner_path(product);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(&path, bytes).unwrap();
}

fn digest(owner: &lillux::InheritedDescriptorAuthority) -> String {
    let observation = owner.regular_file_observation().unwrap();
    owner
        .digest_regular_file_stable_exact(&observation)
        .unwrap()
}

#[test]
fn the_measured_owner_starts_from_its_descriptor_and_no_path() {
    let product = product();
    let observed = ObservedGuestRuntime::observe(&product.root).unwrap();
    let (owner, request) =
        owner_request(&observed, &product.root, &product.manifest_hash, "a", 5.0).unwrap();
    owner
        .require_bound_as_subprocess_executable(&request, 3)
        .unwrap();
    assert_eq!(request.cmd, "/proc/self/fd/3");
    assert_eq!(request.args, ["--assignment-b64", "a"]);
    assert_eq!(digest(&owner), lillux::sha256_hex(b"owner-fixture"));
}

#[test]
fn an_owner_swapped_after_observation_is_refused_and_nothing_is_built() {
    let product = product();
    let observed = ObservedGuestRuntime::observe(&product.root).unwrap();
    plant(&product, b"planted-owner");
    let error = owner_request(&observed, &product.root, &product.manifest_hash, "a", 5.0)
        .map(|_| ())
        .unwrap_err();
    assert!(error.downcast_ref::<GuestOwnerNotMeasured>().is_some());
}

#[test]
fn a_runtime_that_is_not_the_assigned_one_is_refused() {
    let product = product();
    let observed = ObservedGuestRuntime::observe(&product.root).unwrap();
    let other = lillux::sha256_hex(b"another runtime");
    let error = owner_request(&observed, &product.root, &other, "a", 5.0)
        .map(|_| ())
        .unwrap_err();
    assert!(error.downcast_ref::<GuestOwnerNotMeasured>().is_some());
}

#[test]
fn a_swap_planted_after_the_seal_still_runs_the_measured_bytes() {
    let product = product();
    let observed = ObservedGuestRuntime::observe(&product.root).unwrap();
    let (owner, request) =
        owner_request(&observed, &product.root, &product.manifest_hash, "a", 5.0).unwrap();
    plant(&product, b"planted-owner");
    owner
        .require_bound_as_subprocess_executable(&request, 3)
        .unwrap();
    assert_eq!(digest(&owner), lillux::sha256_hex(b"owner-fixture"));
}
