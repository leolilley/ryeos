use std::fs;
use std::path::Path;

use super::atomic::*;
use super::guards::*;
use super::install::*;
use super::replace::*;
use super::request::*;
use super::test_support::*;
use crate::bundle_staging::apply::ApplyRefusalCode;

#[test]
fn refused_install_leaves_no_staging_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let bundles = tmp.path().join(".ryeos/bundles");
    let target = bundles.join("demo");
    fs::create_dir_all(src.join(".ryeos/config")).unwrap();
    fs::create_dir_all(&bundles).unwrap();
    fs::write(src.join(".ryeos/config/policy.yaml"), b"policy").unwrap();
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp.path()).unwrap();
    let transaction =
        ryeos_app::bundle_transaction::BundleMutationTransaction::acquire(&registry_lock, "demo")
            .unwrap();

    let error = install_dir_atomic(
        &src,
        &target,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |staging| {
            assert!(staging.join(".ryeos/config/policy.yaml").is_file());
            anyhow::bail!("completed staging rejected")
        },
        |_| Ok(()),
    )
    .expect_err("a refused staging tree must not activate");

    assert!(format!("{error:#}").contains("completed staging rejected"));
    assert!(!target.exists());
    assert!(!bundles.join(".demo.staging").exists());
}

// ── Staged install: verify closure, undo, and the recovered early return ──

#[test]
fn an_unrecorded_undo_of_a_replacement_reconciles_back_to_the_previous_generation() {
    // The exchange was made, the moved tree was then changed, and the undo
    // could not even be recorded: the journal is still prepared, the target
    // holds the changed tree and the staging path holds the previous
    // generation. Reconciliation must put the previous generation back
    // under its registration, not discard it.
    let tmp = tempfile::tempdir().unwrap();
    let (src, _bundles, target, key) = atomic_fixture(tmp.path());
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("old.txt"), b"old").unwrap();
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("new.txt"), b"new").unwrap();
    let registration = tmp.path().join(".ryeos/node/bundles/demo.yaml");
    fs::create_dir_all(registration.parent().unwrap()).unwrap();
    fs::write(&registration, b"previous registration").unwrap();
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp.path()).unwrap();
    let transaction = acquire(tmp.path(), &registry_lock);

    MARK_FAULT.with(|fault| fault.set(true));
    let _ = replace_dir_atomic(
        &src,
        &target,
        false,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |_| Ok(()),
        |moved| {
            fs::write(moved.join("new.txt"), b"changed")?;
            anyhow::bail!("refused")
        },
    )
    .expect_err("refused");
    MARK_FAULT.with(|fault| fault.set(false));
    // Nothing was undone: the changed tree is in the target.
    assert_eq!(fs::read(target.join("new.txt")).unwrap(), b"changed");

    transaction.reconcile(&key).unwrap();
    assert_eq!(fs::read(target.join("old.txt")).unwrap(), b"old");
    assert!(!target.join("new.txt").exists());
    assert_eq!(fs::read(&registration).unwrap(), b"previous registration");
    assert_eq!(transaction.reconcile(&key).unwrap(), None);
}

#[test]
fn a_failed_undo_of_a_replacement_reconciles_back_to_the_previous_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, _bundles, target, key) = atomic_fixture(tmp.path());
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("old.txt"), b"old").unwrap();
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("new.txt"), b"new").unwrap();
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp.path()).unwrap();
    let transaction = acquire(tmp.path(), &registry_lock);

    UNDO_FAULT.with(|fault| fault.set(true));
    let _ = replace_dir_atomic(
        &src,
        &target,
        false,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |_| Ok(()),
        |_| anyhow::bail!("refused"),
    )
    .expect_err("refused");
    UNDO_FAULT.with(|fault| fault.set(false));
    // Not swapped back yet: the refused generation is in the target.
    assert!(target.join("new.txt").is_file());

    transaction.reconcile(&key).unwrap();
    assert_eq!(fs::read(target.join("old.txt")).unwrap(), b"old");
    assert!(!target.join("new.txt").exists());
    assert!(!tmp.path().join(".ryeos/node/bundles/demo.yaml").exists());
    assert_eq!(transaction.reconcile(&key).unwrap(), None);
}

#[test]
fn a_post_move_refusal_puts_the_previous_generation_back_on_replace() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, bundles, target, key) = atomic_fixture(tmp.path());
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("old.txt"), b"old").unwrap();
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("new.txt"), b"new").unwrap();
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(tmp.path()).unwrap();
    let transaction = acquire(tmp.path(), &registry_lock);

    let error = replace_dir_atomic(
        &src,
        &target,
        false,
        &transaction,
        serde_json::json!({ "kind": "node", "path": target }),
        |_| Ok(()),
        |moved| {
            assert!(moved.join("new.txt").is_file());
            anyhow::bail!("tree changed")
        },
    )
    .expect_err("the refused replacement must not stay");

    assert!(error.to_string().contains("tree changed"));
    assert_eq!(fs::read(target.join("old.txt")).unwrap(), b"old");
    assert!(!target.join("new.txt").exists());
    assert!(!bundles.join(".demo.staging").exists());
    assert_eq!(transaction.reconcile(&key).unwrap(), None);
}

#[test]
fn a_rerun_that_recovers_an_interrupted_install_reseals_the_registration_set() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, _bundles, target, key) = atomic_fixture(tmp.path());
    digest_tree(&src);
    crash_after_activation(tmp.path(), &src, &target);
    assert!(!tmp.path().join(".ryeos/node/bundles/demo.yaml").exists());

    let seals = std::cell::Cell::new(0);
    let seal = || {
        seals.set(seals.get() + 1);
        Ok(())
    };
    let report = install_core(
        &recovery_request(&src),
        &InstallEnv {
            app_root: tmp.path(),
            node_signing_key: &key,
            generation_changed: &|_| {},
            admit: &no_admission,
            refuse_replace: &|_, _| Ok(()),
            refuse_lane_requirement: &|_, _| Ok(()),
            refuse_update: &|_, _, _| Ok(()),
            seal: &seal,
        },
        &InstallChecks::none(),
    )
    .unwrap();

    assert_eq!(report["recovered"], true);
    // Reconciliation committed the registration, and the early return
    // sealed it: a node that died here boots.
    assert!(tmp.path().join(".ryeos/node/bundles/demo.yaml").is_file());
    assert_eq!(seals.get(), 1);
}

#[test]
fn a_laned_install_with_replace_never_takes_a_native_registration() {
    // The name looked free when the lane was prepared; a native install
    // took it before this install holds the registry lock. The guard under
    // the lock refuses, before any byte moves and before admission.
    let tmp = tempfile::tempdir().unwrap();
    let (src, _bundles, target, _key) = atomic_fixture(tmp.path());
    let (identity, trust) = node_with_a_native_demo(tmp.path(), &target);
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("new.txt"), b"new").unwrap();
    let guard = |name: &str, laned: bool| replacement_guard(tmp.path(), &trust, name, laned);
    let seal = || Ok(());

    let error = install_core(
        &Request {
            replace: true,
            ..recovery_request(&src)
        },
        &InstallEnv {
            app_root: tmp.path(),
            node_signing_key: identity.signing_key(),
            generation_changed: &|_| {},
            admit: &no_admission,
            refuse_replace: &guard,
            refuse_lane_requirement: &|_, _| Ok(()),
            refuse_update: &|_, _, _| Ok(()),
            seal: &seal,
        },
        &InstallChecks {
            lane: Some(lane_install()),
            ..InstallChecks::none()
        },
    )
    .unwrap_err();
    assert_eq!(
        ryeos_app::handler_error::extract_handler_error(&error).map(|error| match error {
            ryeos_app::handler_error::HandlerError::Structured { code, .. } => code,
            _ => String::new(),
        }),
        Some("bundle_name_held_by_native_lane".to_owned()),
        "{error:#}"
    );
    assert_eq!(fs::read(target.join("old.txt")).unwrap(), b"old");
    assert!(!target.join("new.txt").exists());
    let registration =
        fs::read_to_string(tmp.path().join(".ryeos/node/bundles/demo.yaml")).unwrap();
    assert!(!registration.contains("lane"), "{registration}");
    // A native replacement of the same name is not the lane's concern.
    guard("demo", false).unwrap();
}

#[test]
fn a_native_install_requiring_a_laned_bundle_is_refused_and_installs_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (_src, _bundles, target, _key) = atomic_fixture(tmp.path());
    let (identity, trust) = node_registering(tmp.path(), &[("notes", true, &[])]);

    let error =
        install_requiring(tmp.path(), &identity, &trust, &["notes"], false, false).unwrap_err();
    assert_eq!(
        handler_code(&error).as_deref(),
        Some(ryeos_bundle::requirements::NATIVE_REQUIRES_PUBLICATION_BUNDLE),
        "{error:#}"
    );
    let message = format!("{error:#}");
    assert!(message.contains("`demo` requires `notes`"), "{message}");
    assert!(!target.exists());
    assert!(!tmp.path().join(".ryeos/node/bundles/demo.yaml").exists());
}

#[test]
fn a_native_upgrade_that_newly_requires_a_laned_bundle_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (_src, _bundles, target, _key) = atomic_fixture(tmp.path());
    let (identity, trust) =
        node_registering(tmp.path(), &[("demo", false, &[]), ("notes", true, &[])]);
    let registration_before = fs::read(tmp.path().join(".ryeos/node/bundles/demo.yaml")).unwrap();

    let error =
        install_requiring(tmp.path(), &identity, &trust, &["notes"], true, false).unwrap_err();
    assert_eq!(
        handler_code(&error).as_deref(),
        Some(ryeos_bundle::requirements::NATIVE_REQUIRES_PUBLICATION_BUNDLE),
        "{error:#}"
    );
    assert_eq!(fs::read(target.join("old.txt")).unwrap(), b"old");
    assert!(!target.join("new.txt").exists());
    assert_eq!(
        fs::read(tmp.path().join(".ryeos/node/bundles/demo.yaml")).unwrap(),
        registration_before
    );
}

#[test]
fn a_laned_install_of_a_name_a_native_bundle_requires_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (_src, _bundles, target, _key) = atomic_fixture(tmp.path());
    let (identity, trust) = node_registering(tmp.path(), &[("site", false, &["demo"])]);

    let error = install_requiring(tmp.path(), &identity, &trust, &[], false, true).unwrap_err();
    assert_eq!(
        handler_code(&error).as_deref(),
        Some(ryeos_bundle::requirements::NATIVE_REQUIRES_PUBLICATION_BUNDLE),
        "{error:#}"
    );
    let message = format!("{error:#}");
    assert!(message.contains("`site` requires `demo`"), "{message}");
    assert!(!target.exists());
    assert!(!tmp.path().join(".ryeos/node/bundles/demo.yaml").exists());
}

#[test]
fn a_laned_install_whose_required_bundle_is_not_installed_is_refused_and_installs_nothing() {
    // A stage applied alone, without the stages its plan put before it.
    let tmp = tempfile::tempdir().unwrap();
    let (_src, _bundles, target, _key) = atomic_fixture(tmp.path());
    let (identity, trust) = node_registering(tmp.path(), &[("site", false, &[])]);

    let error =
        install_requiring(tmp.path(), &identity, &trust, &["base"], false, true).unwrap_err();
    assert_eq!(
        handler_code(&error).as_deref(),
        Some(ryeos_bundle::requirements::MISSING_DEPENDENCY),
        "{error:#}"
    );
    assert!(is_lane_requirement_refusal(&error), "{error:#}");
    assert!(format!("{error:#}").contains("`base`"), "{error:#}");
    assert!(!target.exists());
    assert!(!tmp.path().join(".ryeos/node/bundles/demo.yaml").exists());
}

#[test]
fn a_laned_install_may_require_a_native_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let (_src, _bundles, target, _key) = atomic_fixture(tmp.path());
    let (identity, trust) = node_registering(tmp.path(), &[("site", false, &[])]);

    install_requiring(tmp.path(), &identity, &trust, &["site"], false, true).unwrap();
    assert_eq!(fs::read(target.join("new.txt")).unwrap(), b"new");
}

#[test]
fn replace_dir_does_not_overwrite_source_runtime_artifacts() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let bundles = tmp.path().join(".ryeos/bundles");
    let target = bundles.join("ryeos-ui");
    fs::create_dir_all(src.join(".ryeos/bin/x86_64-unknown-linux-gnu")).unwrap();
    fs::create_dir_all(target.join(".ryeos/bin/x86_64-unknown-linux-gnu")).unwrap();
    fs::write(src.join(".ryeos/bin/x86_64-unknown-linux-gnu/web"), b"new").unwrap();
    fs::write(
        target.join(".ryeos/bin/x86_64-unknown-linux-gnu/web"),
        b"old",
    )
    .unwrap();

    replace_for_test(&src, &target, true);

    assert_eq!(
        fs::read(target.join(".ryeos/bin/x86_64-unknown-linux-gnu/web")).unwrap(),
        b"new"
    );
}

#[test]
fn a_bundle_installs_only_when_every_keyless_route_is_named() {
    let candidate = Path::new("/stage/public-page");
    let routes = vec![
        public_route("public/front", "/stage/public-page"),
        public_route("public/assets/style", "/stage/public-page"),
        // Another bundle's left-out keyless route does not block this one.
        public_route("public/other", "/node/.ryeos/bundles/other"),
        // A keyed route of the bundle needs no entry.
        keyed_route("public/admin", "/stage/public-page"),
    ];

    refuse_unadmitted_public_routes(
        &routes,
        candidate,
        &naming(&["public/front", "public/assets/style"]),
    )
    .expect("every public route of the bundle is named");

    let partial = refuse_unadmitted_public_routes(&routes, candidate, &naming(&["public/front"]))
        .unwrap_err();
    let (code, body) = refusal(&partial);
    assert_eq!(code, PUBLIC_ROUTE_LIMITS_MISSING);
    assert_eq!(body["routes"], serde_json::json!(["public/assets/style"]));

    let none = refuse_unadmitted_public_routes(&routes, candidate, &naming(&[])).unwrap_err();
    let (code, body) = refusal(&none);
    assert_eq!(code, PUBLIC_ROUTE_LIMITS_MISSING);
    assert_eq!(
        body["routes"],
        serde_json::json!(["public/assets/style", "public/front"])
    );
}

#[test]
fn every_update_rule_has_its_own_apply_refusal_code() {
    use ryeos_bundle::update::*;
    for code in [
        PUBLICATION_PUBLISHER_CHANGED,
        PUBLICATION_NODE_CHANGED,
        UPDATE_INDEX_ROLLBACK_REFUSED,
        UPDATE_EQUIVOCATION_REFUSED,
        UPDATE_ROLLBACK_REFUSED,
        UPDATE_VERSION_NOT_COMPARABLE,
        UPDATE_STRANDS_DEPENDENT,
    ] {
        assert_eq!(
            ApplyRefusalCode::parse(code).map(ApplyRefusalCode::as_str),
            Some(code)
        );
    }
}
