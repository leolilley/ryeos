//! A throwaway program the CI host-service job installs at a root-owned path to
//! show the user namespace profile does what it is for: a forked child of the
//! attached image creates a user namespace, a program the image execs does
//! not, and an image at another path is refused.
//!
//! `install <service>` and `remove <service>` run the profile writer exactly as
//! host provision and retire do, for this program's own path. `check` prints
//! what the host does for this program: the probe's verdict (a forked child
//! creating a user namespace) and the program's AppArmor label; `check
//! <program>` also runs that program's own `check` as a program this image
//! execs and prints its lines after `exec'd>`, then runs the same program a
//! second time from an anonymous in-memory file (as the daemon executes a
//! sealed program) and prints its lines after `memfd exec'd>`.

use std::io::Write as _;
use std::os::fd::FromRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, ExitCode};

use lillux::host_service::apparmor::{
    POLICY_DIRECTORY, install_userns_profile, remove_userns_profile, root_profile_loader,
};

fn label(of: &str) -> String {
    std::fs::read_to_string(of)
        .map(|text| text.trim().to_owned())
        .unwrap_or_else(|error| format!("unreadable ({error})"))
}

/// The programs a sandboxed launch execs run with `no_new_privs`, and the
/// child asks for a stacked profile for the next exec by writing it to
/// `/proc/self/attr/exec` (`RYEOS_SMOKE_STACK` names it). The kernel allows a
/// stack under `no_new_privs` because it can only narrow. A failed write
/// stops the exec: nothing runs unstacked.
fn without_new_privileges(command: &mut Command) -> &mut Command {
    let stack = std::env::var("RYEOS_SMOKE_STACK")
        .ok()
        .map(|name| format!("stack {name}"));
    // SAFETY: the hook calls only `prctl`, `open`, `write` and `close`, which
    // are async-signal-safe, between fork and exec.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(request) = &stack {
                let descriptor = libc::open(
                    c"/proc/self/attr/exec".as_ptr(),
                    libc::O_WRONLY | libc::O_CLOEXEC,
                );
                if descriptor < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let written = libc::write(descriptor, request.as_ptr().cast(), request.len());
                let failure = std::io::Error::last_os_error();
                libc::close(descriptor);
                if usize::try_from(written).ok() != Some(request.len()) {
                    return Err(failure);
                }
            }
            Ok(())
        })
    }
}

/// Run `program` from an anonymous in-memory file, the way a sealed program is
/// executed: the image path is `/proc/self/fd/N`, which AppArmor sees as a
/// disconnected path.
fn run_from_memfd(program: &str) -> std::io::Result<std::process::Output> {
    let bytes = std::fs::read(program)?;
    let name = std::ffi::CString::new("userns-smoke-memfd").expect("no interior nul");
    // SAFETY: `memfd_create` takes a valid nul-terminated name and flags, and
    // returns a new descriptor this function owns.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor nothing else owns.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    file.write_all(&bytes)?;
    without_new_privileges(Command::new(format!("/proc/self/fd/{fd}")).arg("check")).output()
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
    // A program this image execs: another copy of this example, at a path no
    // profile names, running its own check.
    if let Some(program) = std::env::args().nth(2) {
        match without_new_privileges(Command::new(&program).arg("check")).output() {
            Ok(out) => {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    println!("exec'd> {line}");
                }
            }
            Err(error) => println!("exec'd program: not run ({error})"),
        }
        match run_from_memfd(&program) {
            Ok(out) => {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    println!("memfd exec'd> {line}");
                }
            }
            Err(error) => println!("memfd exec'd program: not run ({error})"),
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let me = std::env::current_exe().and_then(std::fs::canonicalize);
    let directory = std::path::Path::new(POLICY_DIRECTORY);
    let result = match (arguments.first().map(String::as_str), arguments.get(1), me) {
        (Some("check"), _, _) => return check(),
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
