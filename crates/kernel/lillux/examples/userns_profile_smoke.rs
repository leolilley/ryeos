//! A throwaway program the CI host-service job installs at a root-owned path to
//! show the user namespace profile does what it is for: a forked child of the
//! attached image creates a user namespace, a program the image execs does
//! not, and an image at another path is refused.
//!
//! `install <service>` and `remove <service>` run the profile writer exactly as
//! host provision and retire do, for this program's own path. `check` prints
//! what the host does for this program: the probe's verdict (a forked child
//! creating a user namespace), the program's AppArmor label, and for a program
//! it execs the label and whether it could create one.

use std::process::{Command, ExitCode};

use lillux::host_service::apparmor::{
    POLICY_DIRECTORY, install_userns_profile, remove_userns_profile, root_profile_loader,
};

fn label(of: &str) -> String {
    std::fs::read_to_string(of)
        .map(|text| text.trim().to_owned())
        .unwrap_or_else(|error| format!("unreadable ({error})"))
}

fn check() -> ExitCode {
    let probe = lillux::userns_probe::probe_unprivileged_user_namespace();
    println!("self label: {}", label("/proc/self/attr/current"));
    match &probe {
        Ok(()) => println!("forked child: created a user namespace"),
        Err(refusal) => println!(
            "forked child: refused ({refusal}; apparmor_restricted={})",
            refusal.apparmor_restricted
        ),
    }
    let exec_label = Command::new("/usr/bin/cat")
        .arg("/proc/self/attr/current")
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .unwrap_or_else(|error| format!("not run ({error})"));
    println!("exec'd program label: {exec_label}");
    let exec = Command::new("/usr/bin/unshare")
        .args(["-U", "true"])
        .status();
    match exec {
        Ok(status) if status.success() => println!("exec'd program: created a user namespace"),
        Ok(status) => println!("exec'd program: refused ({status})"),
        Err(error) => println!("exec'd program: not run ({error})"),
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let me = std::env::current_exe().and_then(std::fs::canonicalize);
    let directory = std::path::Path::new(POLICY_DIRECTORY);
    let result = match (arguments.first().map(String::as_str), arguments.get(1), me) {
        (Some("check"), None, _) => return check(),
        (Some("install"), Some(service), Ok(me)) => {
            install_userns_profile(directory, &root_profile_loader(), service, &me)
        }
        (Some("remove"), Some(service), _) => {
            remove_userns_profile(directory, &root_profile_loader(), service)
        }
        _ => {
            eprintln!("usage: userns_profile_smoke check | install <service> | remove <service>");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}
