use super::*;
use ryeos_engine::trust::{BundleLane, TrustStore};
use ryeos_node::bundle_install::atomic::*;
use ryeos_node::bundle_install::guards::*;
use ryeos_node::bundle_install::install::*;
use ryeos_node::bundle_install::request::*;
use ryeos_node::bundle_install::test_support::*;
use ryeos_node::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};

fn refusal_code(error: &anyhow::Error) -> Option<ApplyRefusalCode> {
    ApplyRefusal::find(error).map(ApplyRefusal::code)
}

/// A marker for `demo` at `version`, from record `record`, through index
/// position `sequence`, under the publisher and node every update test
/// shares.
fn marker(version: &str, record: char, sequence: Option<u64>) -> BundleLane {
    let mut marker = BundleLane::publication(
        "a".repeat(64),
        record.to_string().repeat(64),
        "c".repeat(64),
        version,
    );
    marker.index_sequence = sequence;
    marker
}

/// Register `demo` in the lane with `marker`, its installed manifest at
/// the marker's version and its tree holding `old.txt`.
fn register_laned_demo(
    tmp: &Path,
    identity: &ryeos_node_runtime::identity::NodeIdentity,
    marker: &BundleLane,
) {
    let target = tmp.join(".ryeos/bundles/demo");
    write_manifest_version(
        &target,
        "demo",
        &marker.bundle_version,
        &[],
        identity.signing_key(),
    );
    fs::write(target.join("old.txt"), b"old").unwrap();
    let mut registration = serde_json::json!({ "kind": "node", "path": target });
    registration["lane"] = serde_json::to_value(marker).unwrap();
    let yaml = serde_yaml::to_string(&registration).unwrap();
    fs::write(
        tmp.join(".ryeos/node/bundles/demo.yaml"),
        lillux::signature::sign_content(&yaml, identity.signing_key(), "#", None),
    )
    .unwrap();
}

/// Every file under `root` with its bytes, by relative path.
fn tree_bytes(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, at: &Path, into: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, into);
            } else {
                let relative = path.strip_prefix(root).unwrap().display().to_string();
                into.insert(relative, fs::read(&path).unwrap());
            }
        }
    }
    let mut files = std::collections::BTreeMap::new();
    walk(root, root, &mut files);
    files
}

/// What an update must leave alone when it fails: the installed tree's
/// files and the registration file, byte for byte.
struct Before {
    tree: std::collections::BTreeMap<String, Vec<u8>>,
    registration: Vec<u8>,
}

impl Before {
    fn of(tmp: &Path) -> Self {
        Self {
            tree: tree_bytes(&tmp.join(".ryeos/bundles/demo")),
            registration: fs::read(tmp.join(".ryeos/node/bundles/demo.yaml")).unwrap(),
        }
    }

    fn assert_unchanged(&self, tmp: &Path) {
        assert_eq!(tree_bytes(&tmp.join(".ryeos/bundles/demo")), self.tree);
        assert_eq!(
            fs::read(tmp.join(".ryeos/node/bundles/demo.yaml")).unwrap(),
            self.registration
        );
        assert!(!tmp.join(".ryeos/bundles/.demo.staging").exists());
    }
}

fn admit_all(_: &Path, _: bool) -> Result<Vec<ryeos_app::node_config::coherence::BindingRef>> {
    Ok(Vec::new())
}

fn activate_all(_: &Path) -> Result<()> {
    Ok(())
}

/// A node with `demo` registered in the lane at `installed`.
fn node_with_laned_demo(
    tmp: &Path,
    installed: &BundleLane,
) -> (ryeos_node_runtime::identity::NodeIdentity, TrustStore) {
    atomic_fixture(tmp);
    let (identity, trust) = node_registering(tmp, &[]);
    register_laned_demo(tmp, &identity, installed);
    (identity, trust)
}

/// The refusal an update returned: its code and detail.
fn update_refusal(error: &anyhow::Error) -> (ApplyRefusalCode, String) {
    let refusal = ryeos_node::bundle_staging::apply::ApplyRefusal::find(error)
        .unwrap_or_else(|| panic!("no apply refusal in {error:#}"));
    (refusal.code(), refusal.detail().to_owned())
}

fn tar_gz(entries: &[(&str, Option<&[u8]>, tar::EntryType)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    for (path, content, kind) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(*kind);
        header.set_mode(0o644);
        let bytes = content.unwrap_or_default();
        header.set_size(bytes.len() as u64);
        if *kind == tar::EntryType::Symlink {
            header.set_link_name("../../etc/passwd").unwrap();
        }
        // Written raw so a hostile path reaches the extractor unchanged.
        let name = path.as_bytes();
        header.as_old_mut().name[..name.len()].copy_from_slice(name);
        header.set_cksum();
        builder.append(&header, bytes).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

#[test]
fn a_bundle_archive_extracts_its_one_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tar_gz(&[
        ("site/", None, tar::EntryType::Directory),
        (
            "site/.ryeos/manifest.yaml",
            Some(b"name: site\n"),
            tar::EntryType::Regular,
        ),
    ]);
    extract_bundle_archive(&archive, "site", tmp.path()).unwrap();
    assert_eq!(
        fs::read(tmp.path().join("site/.ryeos/manifest.yaml")).unwrap(),
        b"name: site\n"
    );
}

#[test]
fn bundle_replace_operation_refuses_unverified_archive() {
    for (entries, needle) in [
        (
            vec![("site/../escape", Some(&b"x"[..]), tar::EntryType::Regular)],
            "not a plain relative path",
        ),
        (
            vec![("/etc/site", Some(&b"x"[..]), tar::EntryType::Regular)],
            "not a plain relative path",
        ),
        (
            vec![("other/file", Some(&b"x"[..]), tar::EntryType::Regular)],
            "not under the top-level directory",
        ),
        (
            vec![("site/link", None, tar::EntryType::Symlink)],
            "link or special file",
        ),
        (
            vec![("site", Some(&b"x"[..]), tar::EntryType::Regular)],
            "not a directory",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let error = extract_bundle_archive(&tar_gz(&entries), "site", tmp.path()).unwrap_err();
        assert!(format!("{error:#}").contains(needle), "{error:#}");
        assert!(!tmp.path().join("escape").exists());
    }
    let tmp = tempfile::tempdir().unwrap();
    let error = extract_bundle_archive(b"not gzip", "site", tmp.path()).unwrap_err();
    assert!(format!("{error:#}").contains("bundle archive"), "{error:#}");
}

#[test]
fn the_tree_check_accepts_the_staged_bytes_and_names_each_way_they_differ() {
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("tree");
    let expected = digest_tree(&tree);
    let check = |mismatch| verify_tree_digest("demo", &tree, &expected, &test_limits(), mismatch);
    check(ApplyRefusalCode::TreeDigestMismatch).unwrap();

    // A changed byte.
    fs::write(tree.join("a.txt"), b"alphA").unwrap();
    let error = check(ApplyRefusalCode::TreeDigestMismatch).unwrap_err();
    assert_eq!(
        refusal_code(&error),
        Some(ApplyRefusalCode::TreeDigestMismatch)
    );
    let error = check(ApplyRefusalCode::TreeChangedDuringInstall).unwrap_err();
    assert_eq!(
        refusal_code(&error),
        Some(ApplyRefusalCode::TreeChangedDuringInstall)
    );
    fs::write(tree.join("a.txt"), b"alpha").unwrap();
    check(ApplyRefusalCode::TreeDigestMismatch).unwrap();

    // An added file.
    fs::write(tree.join("extra.txt"), b"x").unwrap();
    let error = check(ApplyRefusalCode::TreeDigestMismatch).unwrap_err();
    assert_eq!(
        refusal_code(&error),
        Some(ApplyRefusalCode::TreeDigestMismatch)
    );
    fs::remove_file(tree.join("extra.txt")).unwrap();

    // A link is refused outright, not hashed.
    lillux::tree_entry::test_support::make_symlink(Path::new("a.txt"), &tree.join("link")).unwrap();
    let error = check(ApplyRefusalCode::TreeDigestMismatch).unwrap_err();
    assert_eq!(refusal_code(&error), Some(ApplyRefusalCode::TreeInvalid));
    fs::remove_file(tree.join("link")).unwrap();

    // A group-writable directory (a daemon umask of 002) is refused until
    // the copy's directory modes are set, which the staged check does.
    lillux::tree_entry::test_support::set_mode(&tree.join(".ryeos"), 0o775).unwrap();
    let error = check(ApplyRefusalCode::TreeDigestMismatch).unwrap_err();
    assert_eq!(refusal_code(&error), Some(ApplyRefusalCode::TreeInvalid));
    lillux::set_tree_directory_modes(&tree).unwrap();
    check(ApplyRefusalCode::TreeDigestMismatch).unwrap();
}

#[test]
fn a_post_move_refusal_undoes_an_install_through_the_journal() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, bundles, target, key) = atomic_fixture(tmp.path());
    let expected = digest_tree(&src);
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp.path()).unwrap();
    let transaction = acquire(tmp.path(), &registry_lock);
    let seen_in_place = std::cell::Cell::new(false);

    let error = install_dir_atomic(
        &src,
        &target,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |staging| {
            // The copy is audited and passes; a same-user writer then
            // changes a byte before the install journals it.
            verify_tree_digest(
                "demo",
                staging,
                &expected,
                &test_limits(),
                ApplyRefusalCode::TreeDigestMismatch,
            )?;
            fs::write(staging.join("a.txt"), b"evil!")?;
            Ok(())
        },
        |moved| {
            seen_in_place.set(moved.join("a.txt").is_file());
            verify_tree_digest(
                "demo",
                moved,
                &expected,
                &test_limits(),
                ApplyRefusalCode::TreeChangedDuringInstall,
            )
        },
    )
    .expect_err("a tree that changed after the audit must not stay installed");

    assert!(seen_in_place.get(), "the check ran on the moved tree");
    assert_eq!(
        refusal_code(&error),
        Some(ApplyRefusalCode::TreeChangedDuringInstall)
    );
    assert!(!target.exists());
    assert!(!bundles.join(".demo.staging").exists());
    assert!(!tmp.path().join(".ryeos/node/bundles/demo.yaml").exists());
    // The journal is gone, so there is nothing for a restart to finish.
    assert_eq!(transaction.reconcile(&key).unwrap(), None);
}

#[test]
fn a_failed_undo_leaves_a_journal_that_reconciles_to_the_undo_not_the_install() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, bundles, target, key) = atomic_fixture(tmp.path());
    let expected = digest_tree(&src);
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp.path()).unwrap();
    let transaction = acquire(tmp.path(), &registry_lock);

    UNDO_FAULT.with(|fault| fault.set(true));
    let error = install_dir_atomic(
        &src,
        &target,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |staging| {
            // Changed after the audit, before the journal digest is taken:
            // the journal's digest is the changed tree's, so only the
            // abandoning record stops reconciliation completing it.
            fs::write(staging.join("a.txt"), b"evil!")?;
            Ok(())
        },
        |moved| {
            verify_tree_digest(
                "demo",
                moved,
                &expected,
                &test_limits(),
                ApplyRefusalCode::TreeChangedDuringInstall,
            )
        },
    )
    .expect_err("the moved tree is refused");
    UNDO_FAULT.with(|fault| fault.set(false));
    assert_eq!(
        refusal_code(&error),
        Some(ApplyRefusalCode::TreeChangedDuringInstall)
    );
    // The undo failed: the unverified tree still stands in the target.
    assert!(target.is_dir());

    // Reconciliation finishes the undo and never completes the install.
    let recovered = transaction.reconcile(&key).unwrap();
    assert_eq!(
        recovered,
        Some(ryeos_app::bundle_transaction::BundleOperation::Install)
    );
    assert!(!target.exists());
    assert!(!bundles.join(".demo.staging").exists());
    assert!(!tmp.path().join(".ryeos/node/bundles/demo.yaml").exists());
    assert_eq!(transaction.reconcile(&key).unwrap(), None);
}

#[test]
fn an_unrecorded_undo_says_so_and_reconciles_from_the_tree_on_disk() {
    // The record of the undo fails, so the journal stays prepared and the
    // refusal must not claim the journal records an undo. Reconciliation
    // then decides from the tree on disk: the tree was changed after the
    // journal took its digest, so the digest differs and the tree is removed
    // with no registration. (A tree still equal to the journal's digest
    // would be completed as the install it was prepared as.)
    let tmp = tempfile::tempdir().unwrap();
    let (src, bundles, target, key) = atomic_fixture(tmp.path());
    let expected = digest_tree(&src);
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp.path()).unwrap();
    let transaction = acquire(tmp.path(), &registry_lock);

    MARK_FAULT.with(|fault| fault.set(true));
    let error = install_dir_atomic(
        &src,
        &target,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |_| Ok(()),
        |moved| {
            // Changed after the journal's digest was taken.
            fs::write(moved.join("a.txt"), b"evil!")?;
            verify_tree_digest(
                "demo",
                moved,
                &expected,
                &test_limits(),
                ApplyRefusalCode::TreeChangedDuringInstall,
            )
        },
    )
    .expect_err("the moved tree is refused");
    MARK_FAULT.with(|fault| fault.set(false));
    assert_eq!(
        refusal_code(&error),
        Some(ApplyRefusalCode::TreeChangedDuringInstall)
    );
    let text = format!("{error:#}");
    assert!(text.contains("the undo could not be recorded"), "{text}");
    assert!(text.contains("still prepared"), "{text}");
    assert!(!text.contains("its journal records the undo"), "{text}");
    // Nothing undid the move: the changed tree stands in the target.
    assert!(target.is_dir());

    let recovered = transaction.reconcile(&key).unwrap();
    assert_eq!(
        recovered,
        Some(ryeos_app::bundle_transaction::BundleOperation::Install)
    );
    assert!(!target.exists());
    assert!(!bundles.join(".demo.staging").exists());
    assert!(!tmp.path().join(".ryeos/node/bundles/demo.yaml").exists());
    assert_eq!(transaction.reconcile(&key).unwrap(), None);
}

/// Rerun a staged install over an interrupted install of the tree at
/// `src`, with the stage naming `stage_digest`. Returns the outcome and
/// how many times the registration set was sealed.
fn staged_rerun(
    tmp: &Path,
    src: &Path,
    key: &lillux::crypto::Ed25519SigningKey,
    stage_digest: &str,
) -> (Result<Value>, usize) {
    let converged = |tree: &Path| {
        verify_tree_digest(
            "demo",
            tree,
            stage_digest,
            &test_limits(),
            ApplyRefusalCode::BundleAlreadyInstalled,
        )
    };
    let seals = std::cell::Cell::new(0);
    let seal = || {
        seals.set(seals.get() + 1);
        Ok(())
    };
    let outcome = install_core(
        &recovery_request(src),
        &InstallEnv {
            app_root: tmp,
            node_signing_key: key,
            generation_changed: &|_| {},
            admit: &no_admission,
            refuse_replace: &|_, _| Ok(()),
            refuse_lane_requirement: &|_, _| Ok(()),
            refuse_update: &|_, _, _| Ok(()),
            seal: &seal,
        },
        &InstallChecks {
            converged: &converged,
            ..InstallChecks::none()
        },
    );
    (outcome, seals.get())
}

#[test]
fn a_staged_rerun_seals_a_tree_equal_to_the_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, _bundles, target, key) = atomic_fixture(tmp.path());
    let expected = digest_tree(&src);
    crash_after_activation(tmp.path(), &src, &target);

    let (outcome, seals) = staged_rerun(tmp.path(), &src, &key, &expected);
    outcome.unwrap();
    assert_eq!(seals, 1);
}

#[test]
fn a_staged_rerun_seals_then_refuses_when_the_installed_tree_is_not_the_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, _bundles, target, key) = atomic_fixture(tmp.path());
    digest_tree(&src);
    crash_after_activation(tmp.path(), &src, &target);
    // The stage names other bytes than the interrupted install holds.
    let other = tmp.path().join("other");
    digest_tree(&other);
    fs::write(other.join("a.txt"), b"different").unwrap();
    let stage_digest =
        ryeos_node::bundle_staging::tree_digest_from_dir("demo", &other, &test_limits())
            .unwrap()
            .digest;

    let (outcome, seals) = staged_rerun(tmp.path(), &src, &key, &stage_digest);
    let error = outcome.expect_err("an installed tree that is not the stage is refused");
    assert_eq!(
        refusal_code(&error),
        Some(ApplyRefusalCode::BundleAlreadyInstalled)
    );
    // The crashed install passed admission and its registration is real:
    // it is sealed first, so the node boots, and the refusal comes after.
    assert_eq!(seals, 1);
    assert!(tmp.path().join(".ryeos/node/bundles/demo.yaml").is_file());
    assert!(target.is_dir());
}

/// Update `demo` to `target` (whose manifest is at `target_version`)
/// through the install's own steps, wired as `install_with_checks` wires
/// them: the update rules under the registry lock, and the requirement and
/// target checks on the install's copy.
fn update_demo(
    tmp: &Path,
    identity: &ryeos_node_runtime::identity::NodeIdentity,
    trust: &TrustStore,
    target: &BundleLane,
    allow_rollback: bool,
    admit: &dyn Fn(&Path, bool) -> Result<Vec<ryeos_app::node_config::coherence::BindingRef>>,
    activated: &dyn Fn(&Path) -> Result<()>,
) -> Result<Value> {
    let src = tmp.join("src");
    write_manifest_version(
        &src,
        "demo",
        &target.bundle_version,
        &[],
        identity.signing_key(),
    );
    fs::write(src.join("new.txt"), b"new").unwrap();
    let judge = |name: &str, lane: &LaneInstall, allow: bool| {
        lane_update::judge_lane_update(tmp, trust, name, lane, allow)
    };
    let requirements = |staging: &Path, laned: bool| {
        lane_requirement_guard(tmp, trust, "demo", staging, laned, None)?;
        lane_update::refuse_update_target(tmp, trust, "demo", staging)
    };
    install_core(
        &Request {
            replace: true,
            ..recovery_request(&src)
        },
        &InstallEnv {
            app_root: tmp,
            node_signing_key: identity.signing_key(),
            generation_changed: &|_| {},
            admit,
            refuse_replace: &|_, _| panic!("an update never takes the replacement guard"),
            refuse_lane_requirement: &requirements,
            refuse_update: &judge,
            seal: &|| Ok(()),
        },
        &InstallChecks {
            activated,
            admission_error: &stage_admission_error,
            lane: Some(LaneInstall {
                marker: target.clone(),
                grants: ryeos_bundle::lane::LaneGrants::invoked_only(),
            }),
            update: Some(LaneUpdate { allow_rollback }),
            ..InstallChecks::none()
        },
    )
}

#[test]
fn an_update_to_a_higher_version_replaces_the_tree_and_rewrites_the_marker() {
    let tmp = tempfile::tempdir().unwrap();
    let (identity, trust) = node_with_laned_demo(tmp.path(), &marker("1.0.0", 'b', Some(3)));
    let target = marker("1.1.0", 'd', Some(4));

    let report = update_demo(
        tmp.path(),
        &identity,
        &trust,
        &target,
        false,
        &admit_all,
        &activate_all,
    )
    .unwrap();

    assert_eq!(report["replaced"], true);
    let installed = tmp.path().join(".ryeos/bundles/demo");
    assert!(!installed.join("old.txt").exists());
    assert_eq!(fs::read(installed.join("new.txt")).unwrap(), b"new");
    // The lane stays and its marker is the target's, never dropped.
    assert_eq!(
        lane_update::registration_of(tmp.path(), &trust, "demo")
            .unwrap()
            .and_then(|record| record.lane),
        Some(target.clone())
    );
    let registration =
        fs::read_to_string(tmp.path().join(".ryeos/node/bundles/demo.yaml")).unwrap();
    assert!(registration.contains("lane:"), "{registration}");
    assert!(registration.contains(&target.record_hash), "{registration}");
    assert!(!tmp.path().join(".ryeos/bundles/.demo.staging").exists());
}

#[test]
fn a_lower_version_is_refused_without_allow_rollback_and_accepted_with_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (identity, trust) = node_with_laned_demo(tmp.path(), &marker("1.1.0", 'b', Some(3)));
    let before = Before::of(tmp.path());
    let older = marker("1.0.0", 'd', Some(3));

    let error = update_demo(
        tmp.path(),
        &identity,
        &trust,
        &older,
        false,
        &admit_all,
        &activate_all,
    )
    .unwrap_err();
    let (code, detail) = update_refusal(&error);
    assert_eq!(code, ApplyRefusalCode::UpdateRollbackRefused);
    assert!(detail.starts_with("update_rollback_refused"), "{detail}");
    assert!(
        detail.contains("1.1.0") && detail.contains("1.0.0"),
        "{detail}"
    );
    before.assert_unchanged(tmp.path());

    update_demo(
        tmp.path(),
        &identity,
        &trust,
        &older,
        true,
        &admit_all,
        &activate_all,
    )
    .unwrap();
    assert_eq!(
        lane_update::registration_of(tmp.path(), &trust, "demo")
            .unwrap()
            .and_then(|record| record.lane),
        Some(older)
    );
}

#[test]
fn allow_rollback_lifts_only_the_version_order() {
    let installed = marker("1.1.0", 'b', Some(3));
    let mut other_publisher = marker("1.2.0", 'd', Some(3));
    other_publisher.publisher_fingerprint = "e".repeat(64);
    let mut other_node = marker("1.2.0", 'd', Some(3));
    other_node.node_fingerprint = "e".repeat(64);
    // One refusal per rule `allow_rollback` must not lift.
    let cases = [
        (
            "update_index_rollback_refused",
            marker("1.2.0", 'd', Some(2)),
        ),
        ("update_index_rollback_refused", marker("1.2.0", 'd', None)),
        ("update_equivocation_refused", marker("1.1.0", 'd', Some(3))),
        ("publication_publisher_changed", other_publisher),
        ("publication_node_changed", other_node),
    ];
    for (expected, target) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let (identity, trust) = node_with_laned_demo(tmp.path(), &installed);
        let before = Before::of(tmp.path());
        let error = update_demo(
            tmp.path(),
            &identity,
            &trust,
            &target,
            true,
            &admit_all,
            &activate_all,
        )
        .unwrap_err();
        let (code, detail) = update_refusal(&error);
        assert_eq!(code.as_str(), expected, "{detail}");
        assert!(detail.starts_with(expected), "{expected}: {detail}");
        before.assert_unchanged(tmp.path());
    }
}

#[test]
fn the_installed_version_from_the_same_record_is_already_current() {
    let tmp = tempfile::tempdir().unwrap();
    let installed = marker("1.1.0", 'b', Some(3));
    let (identity, trust) = node_with_laned_demo(tmp.path(), &installed);
    let before = Before::of(tmp.path());

    for allow_rollback in [false, true] {
        let error = update_demo(
            tmp.path(),
            &identity,
            &trust,
            &installed,
            allow_rollback,
            &admit_all,
            &activate_all,
        )
        .unwrap_err();
        assert_eq!(
            update_refusal(&error).0,
            ApplyRefusalCode::UpdateAlreadyCurrent
        );
        before.assert_unchanged(tmp.path());
    }
}

#[test]
fn a_native_bundle_is_never_replaced_by_an_update() {
    let tmp = tempfile::tempdir().unwrap();
    atomic_fixture(tmp.path());
    let (identity, trust) = node_registering(tmp.path(), &[("demo", false, &[])]);
    let before = Before::of(tmp.path());

    let error = update_demo(
        tmp.path(),
        &identity,
        &trust,
        &marker("1.1.0", 'd', Some(4)),
        true,
        &admit_all,
        &activate_all,
    )
    .unwrap_err();

    assert_eq!(update_refusal(&error).0, ApplyRefusalCode::LaneNameRefused);
    before.assert_unchanged(tmp.path());
}

#[test]
fn an_update_of_a_bundle_that_is_not_installed_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    atomic_fixture(tmp.path());
    let (identity, trust) = node_registering(tmp.path(), &[("other", true, &[])]);

    let error = update_demo(
        tmp.path(),
        &identity,
        &trust,
        &marker("1.1.0", 'd', Some(4)),
        false,
        &admit_all,
        &activate_all,
    )
    .unwrap_err();

    assert_eq!(
        update_refusal(&error).0,
        ApplyRefusalCode::BundleNotInstalled
    );
    assert!(!tmp.path().join(".ryeos/bundles/demo").exists());
    assert!(!tmp.path().join(".ryeos/node/bundles/demo.yaml").exists());
}

#[test]
fn an_update_that_strands_a_dependent_is_refused_naming_it() {
    let tmp = tempfile::tempdir().unwrap();
    atomic_fixture(tmp.path());
    // `app` requires `demo` ^1 and is installed in the lane.
    let (identity, trust) = node_registering(tmp.path(), &[("app", true, &["demo"])]);
    register_laned_demo(tmp.path(), &identity, &marker("1.0.0", 'b', Some(3)));
    let before = Before::of(tmp.path());

    let error = update_demo(
        tmp.path(),
        &identity,
        &trust,
        &marker("2.0.0", 'd', Some(4)),
        false,
        &admit_all,
        &activate_all,
    )
    .unwrap_err();
    let (code, detail) = update_refusal(&error);
    assert_eq!(code, ApplyRefusalCode::UpdateStrandsDependent);
    assert!(detail.starts_with("update_strands_dependent"), "{detail}");
    assert!(detail.contains("`app`"), "{detail}");
    before.assert_unchanged(tmp.path());

    // A version `app` accepts goes through.
    update_demo(
        tmp.path(),
        &identity,
        &trust,
        &marker("1.5.0", 'e', Some(4)),
        false,
        &admit_all,
        &activate_all,
    )
    .unwrap();
}

#[test]
fn an_update_whose_binding_strand_refusal_reaches_the_receipt_leaves_the_old_bundle_byte_identical()
{
    let tmp = tempfile::tempdir().unwrap();
    let (identity, trust) = node_with_laned_demo(tmp.path(), &marker("1.0.0", 'b', Some(3)));
    let before = Before::of(tmp.path());
    // Admission of the install's own copy refuses: the replacement would
    // leave an installed binding pinning an artifact it removes.
    let strands =
        |_: &Path, _: bool| -> Result<Vec<ryeos_app::node_config::coherence::BindingRef>> {
            Err(anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
                ryeos_app::node_config::coherence::REPLACEMENT_STRANDS_BINDINGS,
                409,
                "runtime_snapshot_production/render would be left failing",
            )))
        };

    let error = update_demo(
        tmp.path(),
        &identity,
        &trust,
        &marker("1.1.0", 'd', Some(4)),
        false,
        &strands,
        &activate_all,
    )
    .unwrap_err();

    // The copy was made and admitted before anything moved; the refusal
    // is the closed code a receipt carries, naming the binding rule.
    let (code, detail) = update_refusal(&error);
    assert_eq!(code, ApplyRefusalCode::AdmissionRefused);
    assert!(
        detail.contains(ryeos_app::node_config::coherence::REPLACEMENT_STRANDS_BINDINGS),
        "{detail}"
    );
    before.assert_unchanged(tmp.path());
}

#[test]
fn an_update_that_fails_after_the_swap_puts_the_old_bundle_and_marker_back_byte_identical() {
    let tmp = tempfile::tempdir().unwrap();
    let (identity, trust) = node_with_laned_demo(tmp.path(), &marker("1.0.0", 'b', Some(3)));
    let before = Before::of(tmp.path());
    let seen_in_place = std::cell::Cell::new(false);
    // The new tree is in place when this runs, and it refuses.
    let refuse_after_swap = |moved: &Path| -> Result<()> {
        seen_in_place.set(moved.join("new.txt").is_file());
        Err(anyhow::Error::new(
            ryeos_node::bundle_staging::apply::ApplyRefusal::new(
                ApplyRefusalCode::TreeChangedDuringInstall,
                "the tree changed",
            ),
        ))
    };

    let error = update_demo(
        tmp.path(),
        &identity,
        &trust,
        &marker("1.1.0", 'd', Some(4)),
        false,
        &admit_all,
        &refuse_after_swap,
    )
    .unwrap_err();

    assert!(seen_in_place.get(), "the new tree was swapped in first");
    assert_eq!(
        update_refusal(&error).0,
        ApplyRefusalCode::TreeChangedDuringInstall
    );
    before.assert_unchanged(tmp.path());
    // No journal is left for a restart to finish.
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp.path()).unwrap();
    let transaction = acquire(tmp.path(), &registry_lock);
    assert_eq!(transaction.reconcile(identity.signing_key()).unwrap(), None);
}
