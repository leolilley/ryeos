use super::install::*;
use super::{UsernsProfile, UsernsVerdict};
use anyhow::{Result, bail};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("lillux-userns-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("policy")).unwrap();
        Self(root)
    }
    fn policy(&self) -> PathBuf {
        self.0.join("policy")
    }
    fn daemon(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, b"image").unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Recording {
    calls: RefCell<Vec<String>>,
    fail_load: bool,
    fail_unload: bool,
    unavailable: bool,
}

impl ProfileLoader for Recording {
    fn available(&self) -> bool {
        !self.unavailable
    }
    fn load(&self, file: &Path) -> Result<()> {
        self.calls.borrow_mut().push(format!(
            "load {}",
            file.file_name().unwrap().to_string_lossy()
        ));
        if self.fail_load {
            bail!("the kernel refused the profile");
        }
        Ok(())
    }
    fn unload(&self, file: &Path) -> Result<()> {
        if self.unavailable {
            bail!("apparmor_parser is not available");
        }
        if self.fail_unload {
            bail!("the kernel refused to remove the profile");
        }
        self.calls.borrow_mut().push(format!(
            "unload {}",
            file.file_name().unwrap().to_string_lossy()
        ));
        Ok(())
    }
}

fn files(policy: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(policy)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| !name.ends_with(".lock"))
        .collect();
    names.sort();
    names
}

#[test]
fn a_first_provision_writes_the_profile_loads_it_and_records_the_service() {
    let scratch = Scratch::new("first");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording::default();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon).unwrap();
    let profile = UsernsProfile::for_daemon(&daemon).unwrap();
    let text = std::fs::read_to_string(scratch.policy().join(profile.name())).unwrap();
    assert_eq!(
        text,
        profile.render_for(&["ryeos-aaa".to_owned()].into_iter().collect())
    );
    assert!(text.contains("# ryeos-host-service: ryeos-aaa\n"));
    assert_eq!(files(&scratch.policy()), [profile.name().to_owned()]);
    assert_eq!(
        loader.calls.borrow().as_slice(),
        [format!("load .{}.new", profile.name())]
    );
}

#[test]
fn a_repeat_with_the_same_service_changes_and_loads_nothing() {
    let scratch = Scratch::new("repeat");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording::default();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon).unwrap();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon).unwrap();
    assert_eq!(loader.calls.borrow().len(), 1);
}

#[test]
fn two_services_on_one_path_share_one_profile_and_the_grant_outlives_the_first() {
    let scratch = Scratch::new("two");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording::default();
    let profile = UsernsProfile::for_daemon(&daemon).unwrap();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon).unwrap();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-bbb", &daemon).unwrap();
    assert_eq!(files(&scratch.policy()), [profile.name().to_owned()]);

    remove_userns_profile(&scratch.policy(), &loader, "ryeos-aaa").unwrap();
    let text = std::fs::read_to_string(scratch.policy().join(profile.name())).unwrap();
    assert!(!text.contains("ryeos-aaa"));
    assert!(text.contains("# ryeos-host-service: ryeos-bbb\n"));
    assert!(
        !loader
            .calls
            .borrow()
            .iter()
            .any(|c| c.starts_with("unload"))
    );

    remove_userns_profile(&scratch.policy(), &loader, "ryeos-bbb").unwrap();
    assert!(files(&scratch.policy()).is_empty());
    assert_eq!(
        loader.calls.borrow().last().unwrap(),
        &format!("unload {}", profile.name())
    );
}

#[test]
fn an_upgrade_that_moves_the_image_moves_the_service_line_and_drops_the_old_file() {
    let scratch = Scratch::new("move");
    let old = scratch.daemon("old-ryeosd");
    let new = scratch.daemon("new-ryeosd");
    let loader = Recording::default();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &old).unwrap();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &new).unwrap();
    let new_name = UsernsProfile::for_daemon(&new).unwrap().name().to_owned();
    assert_eq!(files(&scratch.policy()), [new_name]);
}

#[test]
fn a_profile_for_another_path_holding_other_services_is_left_alone() {
    let scratch = Scratch::new("other");
    let one = scratch.daemon("one-ryeosd");
    let two = scratch.daemon("two-ryeosd");
    let loader = Recording::default();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &one).unwrap();
    let other = UsernsProfile::for_daemon(&one).unwrap();
    let before = std::fs::read_to_string(scratch.policy().join(other.name())).unwrap();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-bbb", &two).unwrap();
    remove_userns_profile(&scratch.policy(), &loader, "ryeos-bbb").unwrap();
    assert_eq!(
        std::fs::read_to_string(scratch.policy().join(other.name())).unwrap(),
        before
    );
}

#[test]
fn a_family_file_with_no_service_line_or_other_text_is_refused_by_name() {
    let scratch = Scratch::new("foreign");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording::default();
    for text in [
        "profile x /usr/bin/y {\n}\n",
        "abi <abi/4.0>,\n# ryeos-host-service: a\nprofile ryeos-userns-0000000000000000 /x flags=(unconfined) {\n  userns,\n  capability,\n}\n",
    ] {
        let foreign = scratch.policy().join("ryeos-userns-0000000000000000");
        std::fs::write(&foreign, text).unwrap();
        let error = install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon)
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("userns_profile_foreign_file"), "{error}");
        assert!(error.contains("ryeos-userns-0000000000000000"), "{error}");
        let error = remove_userns_profile(&scratch.policy(), &loader, "ryeos-aaa")
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("userns_profile_foreign_file"), "{error}");
        assert_eq!(std::fs::read_to_string(&foreign).unwrap(), text);
        std::fs::remove_file(&foreign).unwrap();
    }
    assert!(loader.calls.borrow().is_empty());
}

#[test]
fn a_failed_load_leaves_neither_the_new_file_nor_a_temporary() {
    let scratch = Scratch::new("failed");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording {
        fail_load: true,
        ..Recording::default()
    };
    let error = install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon);
    assert!(error.is_err());
    assert!(files(&scratch.policy()).is_empty());
}

#[test]
fn a_failed_reload_keeps_the_old_profile_as_it_was() {
    let scratch = Scratch::new("kept");
    let daemon = scratch.daemon("ryeosd");
    let good = Recording::default();
    install_userns_profile(&scratch.policy(), &good, "ryeos-aaa", &daemon).unwrap();
    let name = UsernsProfile::for_daemon(&daemon)
        .unwrap()
        .name()
        .to_owned();
    let before = std::fs::read_to_string(scratch.policy().join(&name)).unwrap();
    let bad = Recording {
        fail_load: true,
        ..Recording::default()
    };
    assert!(install_userns_profile(&scratch.policy(), &bad, "ryeos-bbb", &daemon).is_err());
    assert_eq!(files(&scratch.policy()), std::slice::from_ref(&name));
    assert_eq!(
        std::fs::read_to_string(scratch.policy().join(&name)).unwrap(),
        before
    );
}

#[test]
fn a_path_through_a_symlink_is_refused_before_anything_is_written() {
    let scratch = Scratch::new("link");
    let real = scratch.daemon("real");
    let link = scratch.0.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let loader = Recording::default();
    let error = install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &link)
        .unwrap_err()
        .to_string();
    assert!(error.starts_with("userns_profile_daemon_path"), "{error}");
    assert!(files(&scratch.policy()).is_empty());
    assert!(loader.calls.borrow().is_empty());
}

#[test]
fn a_path_with_a_special_character_is_refused_before_anything_is_written() {
    let scratch = Scratch::new("special");
    let daemon = scratch.daemon("ryeos d");
    let loader = Recording::default();
    let error = install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon)
        .unwrap_err()
        .to_string();
    assert!(error.starts_with("userns_profile_daemon_path"), "{error}");
    assert!(files(&scratch.policy()).is_empty());
}

#[test]
fn a_service_name_that_cannot_be_a_record_line_is_refused() {
    let scratch = Scratch::new("name");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording::default();
    for bad in ["", "a b", "a\nb", "a:b", &"x".repeat(129)] {
        let error = install_userns_profile(&scratch.policy(), &loader, bad, &daemon)
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("userns_profile_service_name"), "{error}");
        assert!(remove_userns_profile(&scratch.policy(), &loader, bad).is_err());
    }
}

#[test]
fn retire_with_no_profile_or_no_policy_directory_is_ok() {
    let scratch = Scratch::new("none");
    let loader = Recording::default();
    remove_userns_profile(&scratch.policy(), &loader, "ryeos-aaa").unwrap();
    remove_userns_profile(&scratch.0.join("absent"), &loader, "ryeos-aaa").unwrap();
    assert!(loader.calls.borrow().is_empty());
}

#[test]
fn the_verdict_type_is_still_reachable_from_the_module() {
    assert_eq!(
        super::userns_verdict(Ok(()), false),
        UsernsVerdict::Permitted
    );
}

#[test]
fn a_provision_that_fails_after_the_install_takes_its_line_out_again() {
    let scratch = Scratch::new("rollback");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording::default();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon).unwrap();
    let name = UsernsProfile::for_daemon(&daemon)
        .unwrap()
        .name()
        .to_owned();
    let error = with_userns_profile(&scratch.policy(), &loader, "ryeos-bbb", &daemon, || {
        bail!("the manager refused")
    })
    .unwrap_err();
    assert_eq!(error.to_string(), "the manager refused");
    let text = std::fs::read_to_string(scratch.policy().join(&name)).unwrap();
    assert!(text.contains("ryeos-aaa") && !text.contains("ryeos-bbb"));

    let alone = Scratch::new("rollback-alone");
    let daemon = alone.daemon("ryeosd");
    assert!(
        with_userns_profile(&alone.policy(), &loader, "ryeos-ccc", &daemon, || {
            bail!("the manager refused")
        })
        .is_err()
    );
    assert!(files(&alone.policy()).is_empty());
}

#[test]
fn a_provision_that_succeeds_keeps_its_line() {
    let scratch = Scratch::new("kept-line");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording::default();
    with_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon, || Ok(())).unwrap();
    assert_eq!(files(&scratch.policy()).len(), 1);
}

#[test]
fn retire_on_a_host_without_apparmor_still_removes_the_file_and_skips_the_unload() {
    let scratch = Scratch::new("gone");
    let daemon = scratch.daemon("ryeosd");
    install_userns_profile(
        &scratch.policy(),
        &Recording::default(),
        "ryeos-aaa",
        &daemon,
    )
    .unwrap();
    let gone = Recording {
        unavailable: true,
        ..Recording::default()
    };
    remove_userns_profile(&scratch.policy(), &gone, "ryeos-aaa").unwrap();
    assert!(files(&scratch.policy()).is_empty());
    assert!(gone.calls.borrow().is_empty());
}

struct Sharing(std::sync::Mutex<Vec<String>>);

impl ProfileLoader for Sharing {
    fn available(&self) -> bool {
        true
    }
    fn load(&self, file: &Path) -> Result<()> {
        // A slow load widens the window in which an unlocked second install
        // would read the old file.
        std::thread::sleep(std::time::Duration::from_millis(20));
        self.0
            .lock()
            .unwrap()
            .push(file.to_string_lossy().into_owned());
        Ok(())
    }
    fn unload(&self, _file: &Path) -> Result<()> {
        Ok(())
    }
}

#[test]
fn two_installs_at_once_on_one_image_both_keep_their_lines() {
    let scratch = Scratch::new("race");
    let daemon = scratch.daemon("ryeosd");
    let policy = scratch.policy();
    let loader = Sharing(std::sync::Mutex::new(Vec::new()));
    std::thread::scope(|scope| {
        for service in ["ryeos-aaa", "ryeos-bbb", "ryeos-ccc", "ryeos-ddd"] {
            let (policy, loader, daemon) = (&policy, &loader, &daemon);
            scope.spawn(move || {
                install_userns_profile(policy, loader, service, daemon).unwrap();
            });
        }
    });
    let name = UsernsProfile::for_daemon(&daemon)
        .unwrap()
        .name()
        .to_owned();
    let text = std::fs::read_to_string(policy.join(&name)).unwrap();
    for service in ["ryeos-aaa", "ryeos-bbb", "ryeos-ccc", "ryeos-ddd"] {
        assert!(
            text.contains(&format!("# ryeos-host-service: {service}\n")),
            "{text}"
        );
    }
    assert_eq!(files(&policy), [name]);
}

#[test]
fn a_service_that_already_held_its_line_keeps_it_when_a_later_provision_fails() {
    let scratch = Scratch::new("had-line");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording::default();
    with_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon, || Ok(())).unwrap();
    let name = UsernsProfile::for_daemon(&daemon)
        .unwrap()
        .name()
        .to_owned();
    let before = std::fs::read_to_string(scratch.policy().join(&name)).unwrap();
    assert!(
        with_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon, || {
            bail!("the manager failed again")
        })
        .is_err()
    );
    assert_eq!(
        std::fs::read_to_string(scratch.policy().join(&name)).unwrap(),
        before
    );
}

#[test]
fn an_upgrade_whose_provision_fails_leaves_the_old_image_its_file_and_line() {
    let scratch = Scratch::new("moved-fail");
    let old = scratch.daemon("old-ryeosd");
    let new = scratch.daemon("new-ryeosd");
    let loader = Recording::default();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &old).unwrap();
    let old_name = UsernsProfile::for_daemon(&old).unwrap().name().to_owned();
    let before = std::fs::read_to_string(scratch.policy().join(&old_name)).unwrap();
    assert!(
        with_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &new, || {
            bail!("the manager failed")
        })
        .is_err()
    );
    assert_eq!(files(&scratch.policy()), std::slice::from_ref(&old_name));
    assert_eq!(
        std::fs::read_to_string(scratch.policy().join(&old_name)).unwrap(),
        before
    );
}

#[test]
fn an_upgrade_whose_provision_works_moves_the_line_after_it() {
    let scratch = Scratch::new("moved-ok");
    let old = scratch.daemon("old-ryeosd");
    let new = scratch.daemon("new-ryeosd");
    let loader = Recording::default();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &old).unwrap();
    let new_name = UsernsProfile::for_daemon(&new).unwrap().name().to_owned();
    with_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &new, || {
        assert_eq!(
            files(&scratch.policy()).len(),
            2,
            "both grants stand while provisioning"
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(files(&scratch.policy()), [new_name]);
}

fn names(services: &[&str]) -> std::collections::BTreeSet<String> {
    services.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn a_sweep_takes_out_the_lines_of_services_the_host_no_longer_has() {
    let scratch = Scratch::new("sweep");
    let daemon = scratch.daemon("ryeosd");
    let loader = Recording::default();
    let profile = UsernsProfile::for_daemon(&daemon).unwrap();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-aaa", &daemon).unwrap();
    install_userns_profile(&scratch.policy(), &loader, "ryeos-bbb", &daemon).unwrap();

    remove_unassociated_userns_profiles(
        &scratch.policy(),
        &loader,
        &names(&["ryeos-aaa", "ryeos-bbb"]),
    )
    .unwrap();
    let both = std::fs::read_to_string(scratch.policy().join(profile.name())).unwrap();
    assert!(both.contains("ryeos-aaa") && both.contains("ryeos-bbb"));

    remove_unassociated_userns_profiles(&scratch.policy(), &loader, &names(&["ryeos-bbb"]))
        .unwrap();
    let text = std::fs::read_to_string(scratch.policy().join(profile.name())).unwrap();
    assert!(!text.contains("ryeos-aaa"));
    assert!(text.contains("# ryeos-host-service: ryeos-bbb\n"));
    assert!(
        !loader
            .calls
            .borrow()
            .iter()
            .any(|c| c.starts_with("unload"))
    );

    remove_unassociated_userns_profiles(&scratch.policy(), &loader, &names(&[])).unwrap();
    assert!(files(&scratch.policy()).is_empty());
    assert!(
        loader
            .calls
            .borrow()
            .iter()
            .any(|c| c.starts_with("unload"))
    );
}

#[test]
fn a_failed_removal_in_a_sweep_is_an_error_and_leaves_the_profile_file() {
    let scratch = Scratch::new("sweep-fail");
    let daemon = scratch.daemon("ryeosd");
    let profile = UsernsProfile::for_daemon(&daemon).unwrap();
    install_userns_profile(
        &scratch.policy(),
        &Recording::default(),
        "ryeos-aaa",
        &daemon,
    )
    .unwrap();
    let failing = Recording {
        fail_unload: true,
        ..Recording::default()
    };
    let error = remove_unassociated_userns_profiles(&scratch.policy(), &failing, &names(&[]))
        .expect_err("the kernel refused the removal");
    assert!(
        format!("{error:#}").contains("refused to remove"),
        "{error:#}"
    );
    assert_eq!(files(&scratch.policy()), [profile.name().to_owned()]);
}

#[test]
fn a_sweep_with_no_policy_directory_or_no_profile_is_ok() {
    let scratch = Scratch::new("sweep-empty");
    let loader = Recording::default();
    remove_unassociated_userns_profiles(&scratch.0.join("absent"), &loader, &names(&[])).unwrap();
    remove_unassociated_userns_profiles(&scratch.policy(), &loader, &names(&[])).unwrap();
    assert!(loader.calls.borrow().is_empty());
}
