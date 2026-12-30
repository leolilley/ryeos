use super::*;
use crate::userns_probe::UsernsRefusal;
use std::path::Path;

fn refusal(apparmor_restricted: bool) -> UsernsRefusal {
    UsernsRefusal {
        stage: "setgroups",
        errno: 13,
        apparmor_restricted,
    }
}

const BASE: &str = "\x20 capability,\n\
    \x20 network,\n\
    \x20 /** rwlkm,\n\
    \x20 mount,\n\
    \x20 remount,\n\
    \x20 umount,\n\
    \x20 pivot_root,\n\
    \x20 ptrace,\n\
    \x20 signal,\n\
    \x20 unix,\n\
    \x20 dbus,\n\
    \x20 mqueue,\n\
    \x20 io_uring,\n";

#[test]
fn the_text_is_the_pinned_pair_of_enforce_profiles() {
    let profile = UsernsProfile::for_daemon(Path::new("/usr/libexec/ryeos/ryeosd")).unwrap();
    let name = profile.name();
    let expected = format!(
        "abi <abi/4.0>,\n\
         include <tunables/global>\n\
         \n\
         profile {name}-sandboxed flags=(attach_disconnected) {{\n\
         {BASE}\
         \x20 /** ix,\n\
         \x20 / r,\n\
         \x20 / ix,\n\
         }}\n\
         \n\
         profile {name} /usr/libexec/ryeos/ryeosd flags=(attach_disconnected) {{\n\
         {BASE}\
         \x20 userns,\n\
         \x20 /** ix,\n\
         \x20 / r,\n\
         \x20 / ix,\n\
         \x20 change_profile -> &{name}-sandboxed,\n\
         }}\n"
    );
    assert_eq!(profile.text(), expected);
}

#[test]
fn only_the_daemon_profile_holds_userns_and_no_exec_changes_a_profile() {
    let profile = UsernsProfile::for_daemon(Path::new("/usr/libexec/ryeos/ryeosd")).unwrap();
    let text = profile.text();
    assert!(!text.contains("unconfined)"));
    assert_eq!(text.matches("  userns,\n").count(), 1);
    let sandboxed = text
        .split("profile ")
        .find(|block| block.starts_with(&sandboxed_profile_name(profile.name())))
        .unwrap();
    assert!(!sandboxed.contains("  userns,"));
    // `ux`, `px` and `cx` change profile at an exec, which the kernel refuses
    // under no_new_privs; only `ix` is used.
    for rule in [" ux,", " Ux,", " px,", " Px,", " cx,", " Cx,"] {
        assert!(!text.contains(rule), "{rule}");
    }
}

#[test]
fn the_name_is_a_digest_of_the_path_so_two_paths_never_share_one() {
    let first = UsernsProfile::for_daemon(Path::new("/opt/ryeos/a/ryeosd")).unwrap();
    let again = UsernsProfile::for_daemon(Path::new("/opt/ryeos/a/ryeosd")).unwrap();
    let second = UsernsProfile::for_daemon(Path::new("/opt/ryeos/b/ryeosd")).unwrap();
    assert_eq!(first.name(), again.name());
    assert_ne!(first.name(), second.name());
    assert!(first.name().starts_with("ryeos-userns-"));
    assert_eq!(first.name().len(), "ryeos-userns-".len() + 16);
}

#[test]
fn a_path_that_is_a_pattern_or_not_a_plain_name_is_refused() {
    for bad in [
        "/opt/ry*s/ryeosd",
        "/opt/ry?s/ryeosd",
        "/opt/[a]/ryeosd",
        "/opt/{a,b}/ryeosd",
        "/opt/^x/ryeosd",
        "/opt/\"x\"/ryeosd",
        "/opt/`x`/ryeosd",
        "/opt/a b/ryeosd",
        "/opt/a\tb/ryeosd",
        "/opt/a\nb/ryeosd",
        "/opt/@{HOME}/ryeosd",
        "/opt/a\\b/ryeosd",
        "/opt/a,b/ryeosd",
        "/opt/a;b/ryeosd",
        "/opt/a#b/ryeosd",
        "/opt/caf\u{e9}/ryeosd",
    ] {
        assert!(
            matches!(
                UsernsProfile::for_daemon(Path::new(bad)),
                Err(UsernsProfileRefusal::SpecialCharacter(_))
            ),
            "{bad:?} must be refused"
        );
    }
}

#[test]
fn a_relative_path_is_refused() {
    assert_eq!(
        UsernsProfile::for_daemon(Path::new("ryeosd")),
        Err(UsernsProfileRefusal::NotAbsolute)
    );
}

#[test]
fn a_path_that_is_not_canonical_is_refused() {
    for bad in [
        "/opt/./ryeos/ryeosd",
        "/opt/../ryeos/ryeosd",
        "/opt//ryeos/ryeosd",
        "/opt/ryeos/ryeosd/",
        "/",
    ] {
        assert_eq!(
            UsernsProfile::for_daemon(Path::new(bad)),
            Err(UsernsProfileRefusal::NotCanonical),
            "{bad:?} must be refused"
        );
    }
    assert!(UsernsProfile::for_daemon(Path::new("/opt/.ryeos/..d/ryeosd")).is_ok());
}

#[cfg(unix)]
#[test]
fn a_path_that_is_not_text_is_refused() {
    use std::os::unix::ffi::OsStrExt;
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/opt/\xff/ryeosd"));
    assert_eq!(
        UsernsProfile::for_daemon(path),
        Err(UsernsProfileRefusal::NotText)
    );
}

#[test]
fn a_probe_that_succeeds_is_permitted_with_or_without_a_profile() {
    assert_eq!(userns_verdict(Ok(()), false), UsernsVerdict::Permitted);
    assert_eq!(userns_verdict(Ok(()), true), UsernsVerdict::Permitted);
}

#[test]
fn a_restricted_host_without_the_profile_names_the_missing_profile() {
    assert_eq!(
        userns_verdict(Err(refusal(true)), false),
        UsernsVerdict::RestrictedNoProfile
    );
}

#[test]
fn a_restricted_host_that_refuses_with_the_profile_loaded_says_it_does_not_apply() {
    assert_eq!(
        userns_verdict(Err(refusal(true)), true),
        UsernsVerdict::RestrictedProfileDoesNotApply
    );
}

#[test]
fn a_failure_with_the_restriction_off_stays_the_probes_own_refusal() {
    for loaded in [false, true] {
        assert_eq!(
            userns_verdict(Err(refusal(false)), loaded),
            UsernsVerdict::ProbeFailed(refusal(false))
        );
    }
}
