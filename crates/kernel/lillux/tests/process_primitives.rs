//! Process-primitive hardening for `lillux::exec` (Unix).
//!
//! Covers the synchronous runner (`run`), the spawn/wait split
//! (`spawn` → `RunningProcess::wait`), detached spawn (`spawn_detached`),
//! liveness (`is_alive`), and termination (`kill`). The most load-bearing
//! contract exercised here is `env_clear`: `SubprocessRequest::envs` is
//! authoritative, so parent variables must NOT leak into the child — this is
//! the secret-scoping guarantee documented on `SubprocessRequest`.

#![cfg(unix)]

use std::io::{Read as _, Write as _};

use lillux::{
    CooperativeChildTermination, OutputLimitExceeded, SubprocessLimits, SubprocessRequest,
    configure_subprocess_limits, is_alive, kill, run, run_inherited_stdio, sealed_executable_memfd,
    sealed_executable_memfd_from_reader, sealed_memfd, spawn, spawn_detached,
    spawn_detached_from_executable, supervised_launcher_status_pipe, validate_subprocess_limits,
};

/// A `/bin/sh -c <args>` request with a generous default timeout and an
/// empty (authoritative) environment.
fn sh(args: &[&str]) -> SubprocessRequest {
    SubprocessRequest {
        cmd: "/bin/sh".to_string(),
        argv0: None,
        args: args.iter().map(|s| s.to_string()).collect(),
        cwd: None,
        envs: vec![],
        stdin_data: None,
        timeout: 30.0,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    }
}

/// A PATH sufficient for the child to resolve coreutils (`sleep`, `cat`).
fn path_env() -> Vec<(String, String)> {
    vec![("PATH".to_string(), "/usr/bin:/bin".to_string())]
}

// ── run: output, exit codes, stdin ─────────────────────────────────────

#[test]
fn run_captures_stdout_and_zero_exit() {
    let r = run(sh(&["-c", "printf hello"]));
    assert!(r.success);
    assert_eq!(r.exit_code, 0);
    assert_eq!(r.stdout, "hello");
    assert!(!r.timed_out);
}

/// A child that writes and exits at once races the capture drain's stop
/// against its final read. Every run must return the whole output on both
/// streams.
#[test]
fn run_never_loses_output_of_a_child_that_exits_immediately() {
    for round in 0..200 {
        let r = run(sh(&["-c", "printf hello; printf oops >&2"]));
        assert_eq!(r.stdout, "hello", "stdout lost on round {round}");
        assert_eq!(r.stderr, "oops", "stderr lost on round {round}");
        assert!(r.success);
    }
}

#[test]
fn run_never_loses_the_tail_of_larger_output_from_an_immediate_exit() {
    for round in 0..20 {
        let mut request = sh(&["-c", "head -c 300000 /dev/zero | tr '\\0' x; printf END"]);
        request.envs = path_env();
        let r = run(request);
        assert_eq!(r.stdout.len(), 300_003, "short capture on round {round}");
        assert!(r.stdout.ends_with("xEND"), "tail lost on round {round}");
    }
}

#[test]
fn run_can_preserve_argv0_while_executing_another_path() {
    let mut request = sh(&["-c", "printf %s \"$0\""]);
    request.argv0 = Some("/project/.venv/bin/python".to_string());

    let result = run(request);

    assert!(result.success, "stderr: {}", result.stderr);
    assert_eq!(result.stdout, "/project/.venv/bin/python");
}

#[test]
fn typed_duplex_channel_is_installed_at_its_exact_child_descriptor() {
    let (mut parent, child) = lillux::inherited_duplex_channel_pair().unwrap();
    let mut request = sh(&["-c", "printf mapped >&9"]);
    child
        .bind_to_subprocess_request(&mut request, "RYEOS_TEST_CHANNEL_FD", 9)
        .unwrap();
    assert!(
        request
            .envs
            .contains(&("RYEOS_TEST_CHANNEL_FD".to_owned(), "9".to_owned()))
    );
    // The request now retains the child endpoint. Keeping this parent-owned
    // clone would prevent EOF even after the real child has exited.
    drop(child);
    let result = run(request);
    assert!(result.success, "{}", result.stderr);
    let mut message = String::new();
    parent.read_to_string(&mut message).unwrap();
    assert_eq!(message, "mapped");
}

#[test]
fn typed_duplex_channel_can_replace_child_standard_input_as_full_duplex() {
    let (mut parent, child) = lillux::inherited_duplex_channel_pair().unwrap();
    parent.write_all(b"mapped-zero\n").unwrap();
    let mut request = sh(&["-c", "read value; printf '%s' \"$value\" >&0"]);
    child
        .bind_to_subprocess_request(&mut request, "RYEOS_TEST_CHANNEL_FD", 0)
        .unwrap();
    assert!(
        request
            .envs
            .contains(&("RYEOS_TEST_CHANNEL_FD".to_owned(), "0".to_owned()))
    );
    drop(child);
    let result = run(request);
    assert!(result.success, "{}", result.stderr);
    let mut message = String::new();
    parent.read_to_string(&mut message).unwrap();
    assert_eq!(message, "mapped-zero");
}

#[test]
fn direct_child_input_eof_preserves_final_stdout_capture() {
    let (mut parent, child) = lillux::inherited_duplex_channel_pair().unwrap();
    let mut request = sh(&["-c", "/bin/cat"]);
    request.timeout = 30.0;
    child.bind_as_subprocess_stdin(&mut request).unwrap();
    drop(child);
    let running = spawn(request).unwrap();
    let deadline = lillux::time::MonotonicDeadline::after(std::time::Duration::from_secs(10));
    parent
        .with_deadline(deadline)
        .write_all(b"final output\n")
        .unwrap();
    parent.shutdown_write().unwrap();
    let result = running.wait();
    assert!(result.success, "{}", result.stderr);
    assert_eq!(result.stdout, "final output\n");
}

#[test]
fn interactive_standard_input_refuses_buffered_input() {
    let (_parent, child) = lillux::inherited_duplex_channel_pair().unwrap();
    let mut request = sh(&["-c", "read value"]);
    request.stdin_data = Some("buffered".into());
    assert!(child.bind_as_subprocess_stdin(&mut request).is_err());
    assert!(request.inherited_fd_mappings.is_empty());
}

#[test]
fn final_spawn_refuses_buffered_input_with_any_fd_zero_mapping() {
    for buffer_after_bind in [false, true] {
        let (_parent, child) = lillux::inherited_duplex_channel_pair().unwrap();
        let mut request = sh(&["-c", "read value"]);
        if buffer_after_bind {
            child.bind_as_subprocess_stdin(&mut request).unwrap();
            request.stdin_data = Some("late buffered input".into());
        } else {
            request.stdin_data = Some("early buffered input".into());
            child
                .bind_to_subprocess_request(&mut request, "RYEOS_TEST_CHANNEL_FD", 0)
                .unwrap();
        }
        let failure = lillux::spawn(request)
            .err()
            .expect("conflicting spawn refused");
        assert!(
            failure
                .stderr
                .contains("buffered stdin conflicts with an inherited fd-0 mapping"),
            "{failure:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn held_launch_can_exchange_duplex_input_and_observed_stdout_after_release() {
    use std::ffi::OsStr;

    let temp = tempfile::tempdir().unwrap();
    let selected = temp.path().join("selected");
    let moved = temp.path().join("moved");
    std::fs::create_dir(&selected).unwrap();
    std::fs::copy("/bin/sh", selected.join("guest")).unwrap();
    let cwd = lillux::PinnedDirectory::open(&selected).unwrap().unwrap();
    let executable = cwd
        .open_pinned_regular(OsStr::new("guest"), false)
        .unwrap()
        .unwrap()
        .into_inherited_descriptor_path()
        .unwrap();
    let cwd_authority = cwd.into_inherited_descriptor_path().unwrap();
    let (mut parent, child) = lillux::inherited_duplex_channel_pair().unwrap();
    let mut request = sh(&[
        "-c",
        "IFS= read -r value; printf '%s\\n' \"$value\"; pwd -P",
    ]);
    request.timeout = 30.0;
    request.cwd = Some(cwd_authority.path().to_str().unwrap().to_owned());
    request.inherited_fds.push(cwd_authority);
    child.bind_as_subprocess_stdin(&mut request).unwrap();
    assert!(request.envs.is_empty());
    drop(child);

    executable
        .bind_as_subprocess_executable_at_source(&mut request)
        .unwrap();

    let pending = lillux::spawn_awaiting_attachment(request).expect("held child");
    assert!(pending.exact_process_identity().is_ok());
    std::fs::rename(&selected, &moved).unwrap();
    std::fs::create_dir(&selected).unwrap();
    std::fs::copy("/bin/false", selected.join("guest")).unwrap();
    let mut running = pending.release_after_attachment().expect("release child");
    let mut stdout = running.take_stdout_reader().expect("capture reader");
    let observer = std::thread::spawn(move || -> std::io::Result<String> {
        let deadline = lillux::time::MonotonicDeadline::after(std::time::Duration::from_secs(10));
        parent
            .with_deadline(deadline)
            .write_all(b"held-interactive\n")
            .map_err(|error| std::io::Error::new(error.kind(), format!("write: {error}")))?;
        let mut response = Vec::new();
        let mut chunk = [0; 128];
        loop {
            let count = stdout
                .read_until(&mut chunk, deadline)
                .map_err(|error| std::io::Error::new(error.kind(), format!("read: {error}")))?;
            if count == 0 {
                break;
            }
            response.extend_from_slice(&chunk[..count]);
        }
        String::from_utf8(response).map_err(std::io::Error::other)
    });

    let completion = match running.wait_for_natural_exit(std::time::Duration::from_secs(30)) {
        Ok(completion) => completion,
        Err(running) => {
            running.abort();
            panic!("held interactive child did not finish naturally");
        }
    };
    let observed = observer
        .join()
        .expect("observer task")
        .expect("observe stdout");

    assert!(completion.success, "{}", completion.stderr);
    assert_eq!(observed, format!("held-interactive\n{}\n", moved.display()));
}

#[test]
fn run_propagates_nonzero_exit_code() {
    let r = run(sh(&["-c", "exit 3"]));
    assert!(!r.success);
    assert_eq!(r.exit_code, 3);
}

#[test]
fn run_writes_stdin_to_child() {
    let mut request = sh(&["-c", "cat"]);
    request.envs = path_env();
    request.stdin_data = Some("piped-input".to_string());
    let r = run(request);
    assert!(r.success, "stderr: {}", r.stderr);
    assert_eq!(r.stdout, "piped-input");
}

#[test]
fn running_process_exposes_only_a_bounded_stderr_diagnostic_tail() {
    let mut request = sh(&[
        "-c",
        "printf prefix >&2; printf '%03000d' 0 >&2; printf diagnostic-tail >&2; sleep 2",
    ]);
    request.envs = path_env();
    let running = spawn(request).expect("spawn diagnostic process");
    let mut diagnostic = None;
    for _ in 0..500 {
        diagnostic = running.stderr_diagnostic_tail();
        if diagnostic
            .as_deref()
            .is_some_and(|value| value.contains("diagnostic-tail"))
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let diagnostic = diagnostic.expect("captured stderr diagnostic");
    assert!(diagnostic.contains("diagnostic-tail"));
    assert!(!diagnostic.contains("prefix"));
    assert!(diagnostic.len() < 2_200);
    running.abort();
}

#[test]
fn bounded_natural_exit_wait_preserves_running_ownership_or_returns_output() {
    let mut exiting = sh(&["-c", "printf natural-exit >&2; exit 9"]);
    exiting.envs = path_env();
    let exited = match spawn(exiting)
        .expect("spawn exiting process")
        .wait_for_natural_exit(std::time::Duration::from_secs(10))
    {
        Ok(exited) => exited,
        Err(running) => {
            running.abort();
            panic!("process did not exit within the bounded wait")
        }
    };
    assert_eq!(exited.exit_code, 9);
    assert!(exited.stderr.contains("natural-exit"));

    let mut alive = sh(&["-c", "sleep 60"]);
    alive.envs = path_env();
    let running = spawn(alive).expect("spawn running process");
    let running = match running.wait_for_natural_exit(std::time::Duration::from_millis(20)) {
        Ok(_) => panic!("process exited before the bounded ownership check"),
        Err(running) => running,
    };
    running.abort();
}

#[test]
fn run_installs_max_open_files_before_exec() {
    let mut request = sh(&["-c", "ulimit -n"]);
    request.limits = Some(SubprocessLimits {
        max_open_files: Some(64),
        ..SubprocessLimits::default()
    });

    let result = run(request);

    assert!(result.success, "stderr: {}", result.stderr);
    assert_eq!(result.stdout.trim(), "64");
}

#[test]
fn run_installs_memory_cpu_and_process_limits_before_exec() {
    // Read the installed soft limits from the kernel's own report of the
    // exec'd process, which needs no shell-specific `ulimit` option.
    // RLIMIT_NPROC counts this UID's other host tasks too; observing the
    // installed value must not depend on the developer's current process count.
    let mut request = sh(&[]);
    request.cmd = "/bin/cat".to_string();
    request.args = vec!["/proc/self/limits".to_string()];
    request.limits = Some(SubprocessLimits {
        max_address_space_bytes: Some(256 * 1024 * 1024),
        max_cpu_seconds: Some(3),
        max_processes: Some(512),
        ..SubprocessLimits::default()
    });

    let result = run(request);

    assert!(result.success, "stderr: {}", result.stderr);
    let soft_limit = |label: &str| -> String {
        result
            .stdout
            .lines()
            .find_map(|line| line.strip_prefix(label))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("no `{label}` row in {:?}", result.stdout))
            .to_owned()
    };
    assert_eq!(
        [
            soft_limit("Max address space"),
            soft_limit("Max cpu time"),
            soft_limit("Max processes"),
        ],
        ["268435456", "3", "512"]
    );
}

#[test]
fn validation_rejects_zero_kernel_resource_limits() {
    for limits in [
        SubprocessLimits {
            max_address_space_bytes: Some(0),
            ..SubprocessLimits::default()
        },
        SubprocessLimits {
            max_cpu_seconds: Some(0),
            ..SubprocessLimits::default()
        },
        SubprocessLimits {
            max_processes: Some(0),
            ..SubprocessLimits::default()
        },
    ] {
        assert!(validate_subprocess_limits(Some(&limits)).is_err());
    }
}

#[test]
fn configure_limits_applies_to_an_arbitrary_command() {
    let limits = SubprocessLimits {
        max_open_files: Some(64),
        ..SubprocessLimits::default()
    };
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", "ulimit -n"]);

    configure_subprocess_limits(&mut command, Some(&limits)).unwrap();
    let output = command.output().unwrap();

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "64");
}

#[test]
fn validation_is_side_effect_free_and_rejects_an_unbounded_limit() {
    let limits = SubprocessLimits {
        max_open_files: Some(u64::MAX),
        ..SubprocessLimits::default()
    };

    let error = validate_subprocess_limits(Some(&limits)).unwrap_err();

    assert!(error.contains("max_open_files"), "{error}");
}

#[test]
fn spawn_rejects_an_unbounded_open_file_limit_before_fork() {
    let mut request = sh(&["-c", "true"]);
    request.limits = Some(SubprocessLimits {
        max_open_files: Some(u64::MAX),
        ..SubprocessLimits::default()
    });

    let Err(result) = spawn(request) else {
        panic!("an invalid resource limit must prevent spawn");
    };

    assert_eq!(result.pid, 0);
    assert!(
        result.stderr.contains("max_open_files"),
        "{}",
        result.stderr
    );
}

// ── env_clear: the secret-scoping contract ─────────────────────────────

#[test]
fn run_env_is_authoritative_no_parent_leak() {
    // HOME is present in the test process, but the child must not see it
    // (env_clear) unless it is passed explicitly through `envs`. Execute
    // `env` directly because a shell is allowed to synthesize variables such
    // as PATH after it starts with an otherwise empty environment.
    assert!(
        std::env::var_os("HOME").is_some(),
        "test runner must set HOME"
    );

    let mut request = sh(&[]);
    request.cmd = "/usr/bin/env".to_string();
    let absent = run(request);
    assert!(
        !absent.stdout.lines().any(|line| line.starts_with("HOME=")),
        "parent env must not leak into the child: {}",
        absent.stdout
    );

    let mut with_env = sh(&[]);
    with_env.cmd = "/usr/bin/env".to_string();
    with_env.envs = vec![("HOME".to_string(), "explicit".to_string())];
    let explicit = run(with_env);
    assert!(
        explicit.stdout.lines().any(|line| line == "HOME=explicit"),
        "an explicitly-passed env var must reach the child: {}",
        explicit.stdout
    );
}

// ── timeout kills the process group ────────────────────────────────────

#[test]
fn run_times_out_and_terminates() {
    let start = std::time::Instant::now();
    let mut request = sh(&["-c", "sleep 60"]);
    request.envs = path_env();
    request.timeout = 0.5;

    let r = run(request);

    assert!(r.timed_out, "expected timeout; stderr: {}", r.stderr);
    assert!(!r.success);
    assert!(
        start.elapsed().as_secs_f64() < 30.0,
        "timeout must fire well before the 60s sleep completes"
    );
    assert!(
        r.stderr.contains("timed out"),
        "stderr must explain the timeout; got: {}",
        r.stderr
    );
}

#[test]
fn normal_completion_cleans_up_background_group_members() {
    let mut request = sh(&["-c", "sleep 30 & printf %s $!"]);
    request.envs = path_env();

    let result = run(request);

    assert!(result.success, "stderr: {}", result.stderr);
    let background_pid: u32 = result.stdout.parse().expect("background pid");
    for _ in 0..1000 {
        if !is_alive(background_pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        !is_alive(background_pid),
        "background group member survived synchronous completion"
    );
}

// ── bounded daemon-side output retention ──────────────────────────────

#[test]
fn stdout_limit_is_an_explicit_failed_outcome() {
    let mut request = sh(&["-c", "printf 0123456789"]);
    request.limits = Some(SubprocessLimits {
        max_stdout_bytes: Some(5),
        ..SubprocessLimits::default()
    });

    let result = run(request);

    assert!(!result.success);
    assert!(!result.timed_out);
    assert_eq!(
        result.output_limit_exceeded,
        Some(OutputLimitExceeded::Stdout)
    );
    assert!(result.stdout_truncated);
    assert!(!result.stderr_truncated);
    assert_eq!(result.stdout, "01234");
    assert!(result.stderr.contains("output retention limit"));
}

#[test]
fn output_overflow_terminates_a_continuously_writing_group() {
    let mut request = sh(&["-c", "while :; do printf 0123456789; done"]);
    request.timeout = 60.0;
    request.limits = Some(SubprocessLimits {
        max_stdout_bytes: Some(1024),
        ..SubprocessLimits::default()
    });
    let started = std::time::Instant::now();

    let result = run(request);

    assert_eq!(
        result.output_limit_exceeded,
        Some(OutputLimitExceeded::Stdout)
    );
    assert!(result.stdout_truncated);
    assert_eq!(result.stdout.len(), 1024);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "output overflow must terminate before the ordinary timeout"
    );
}

// ── immutable descriptor-backed protocol data ─────────────────────────

#[test]
#[cfg(target_os = "linux")]
fn sealed_memfd_is_rewound_cloexec_and_immutable() {
    let file = sealed_memfd(c"lillux-test", b"sealed protocol bytes").expect("sealed memfd");
    let fd = file.inherited_descriptor().unwrap() as i32;
    assert!(fd > libc::STDERR_FILENO);
    assert_eq!(file.file_identity().unwrap().mode() & 0o777, 0o600);

    let descriptor_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(descriptor_flags >= 0);
    assert_ne!(descriptor_flags & libc::FD_CLOEXEC, 0);

    let required_seals =
        libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    let observed_seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    assert_eq!(observed_seals & required_seals, required_seals);

    assert_eq!(unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) }, 0);
    let (bytes, _) = file.read_regular_file_stable_bounded(128).unwrap();
    assert_eq!(bytes, b"sealed protocol bytes");

    assert_eq!(
        unsafe { libc::write(fd, b"mutation".as_ptr().cast(), 8) },
        -1
    );
    let error = std::io::Error::last_os_error();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
}

#[test]
#[cfg(target_os = "linux")]
fn sealed_executable_memfd_is_owner_executable_and_not_permission_writable() {
    let file =
        sealed_executable_memfd(c"lillux-executable-test", b"executable bytes").expect("memfd");
    assert_eq!(file.file_identity().unwrap().mode() & 0o777, 0o500);
}

#[test]
#[cfg(target_os = "linux")]
fn streamed_executable_memfd_requires_exact_digest_size_and_seals() {
    let bytes = b"exact retained executable";
    let hash = lillux::sha256_hex(bytes);
    let mut source = bytes.as_slice();
    let handle = sealed_executable_memfd_from_reader(
        c"lillux-streamed-executable",
        &mut source,
        bytes.len() as u64,
        &hash,
        1024,
    )
    .unwrap();
    assert_eq!(handle.file_identity().unwrap().mode() & 0o777, 0o500);
    let observation = handle.regular_file_observation().unwrap();
    assert_eq!(
        handle
            .digest_regular_file_stable_exact(&observation)
            .unwrap(),
        hash
    );
    let mut truncated = &bytes[..bytes.len() - 1];
    assert!(
        sealed_executable_memfd_from_reader(
            c"lillux-streamed-truncated",
            &mut truncated,
            bytes.len() as u64,
            &hash,
            1024
        )
        .is_err()
    );
    let mut extra = b"exact retained executable!".as_slice();
    assert!(
        sealed_executable_memfd_from_reader(
            c"lillux-streamed-extra",
            &mut extra,
            bytes.len() as u64,
            &hash,
            1024
        )
        .is_err()
    );
    let mut wrong = bytes.as_slice();
    assert!(
        sealed_executable_memfd_from_reader(
            c"lillux-streamed-wrong",
            &mut wrong,
            bytes.len() as u64,
            &"0".repeat(64),
            1024
        )
        .is_err()
    );
}

#[test]
#[cfg(not(target_os = "linux"))]
fn sealed_memfd_fails_closed_off_linux() {
    let error = sealed_memfd(c"lillux-test", b"payload").unwrap_err();
    assert!(error.contains("only on Linux"), "{error}");
}

// ── trusted-launcher target identity supervision ──────────────────────

#[cfg(target_os = "linux")]
fn supervised_launcher_protocol_shell(script: &str, timeout: f64) -> SubprocessRequest {
    supervised_launcher_protocol_shell_after(script, timeout, "0")
}

/// Like the protocol shell, but the launcher reports its target PID only
/// after `report_delay_secs` (a `sleep` argument).
#[cfg(target_os = "linux")]
fn supervised_launcher_protocol_shell_after(
    script: &str,
    timeout: f64,
    report_delay_secs: &str,
) -> SubprocessRequest {
    let status = supervised_launcher_status_pipe().expect("status pipe");
    let status_fd = status.writer_descriptor().unwrap() as i32;
    // Like the real isolation launch, the mock target inherits the retained
    // wrapper's Lillux-owned session/process group. The status PID identifies
    // the target for accounting, while the wrapper keeps the shared PGID owned.
    let wrapper_script = format!(
        "/bin/sh -c 'exec /bin/sh -c \"$1\"' \
         ryeos-target '{script}' & target=$!; sleep {report_delay_secs}; \
         printf '{{\"child-pid\":%s}}\\n' \"$target\" > /proc/self/fd/{status_fd}; wait \"$target\""
    );
    let mut request = sh(&["-c", &wrapper_script]);
    request.envs = path_env();
    request.timeout = timeout;
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);
    request
}

// A real multi-second sleep is unavoidable here: the old fixed 5 s setup
// limit can only be shown gone by a launcher that reports later than 5 s.
#[test]
#[cfg(target_os = "linux")]
fn slow_launcher_report_within_request_deadline_succeeds() {
    let started = std::time::Instant::now();
    let running = spawn(supervised_launcher_protocol_shell_after(
        "sleep 30", 20.0, "6",
    ))
    .unwrap_or_else(|failure| panic!("slow launcher must succeed: {}", failure.stderr));
    assert!(started.elapsed() >= std::time::Duration::from_secs(6));
    assert_ne!(running.pid, 0);
    // The request deadline (20 s, 14 s past the report) still ends the run and cleans up.
    assert!(running.wait().timed_out);
}

#[test]
#[cfg(target_os = "linux")]
fn silent_launcher_fails_at_request_deadline_with_bound_named() {
    let started = std::time::Instant::now();
    let failure = match spawn(supervised_launcher_protocol_shell_after(
        "sleep 30", 1.0, "30",
    )) {
        Ok(running) => {
            drop(running.wait());
            panic!("launcher that never reports must not spawn");
        }
        Err(failure) => failure,
    };
    let elapsed = started.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(30), "{elapsed:?}");
    assert!(
        failure
            .stderr
            .contains("did not report its target PID after waiting"),
        "{}",
        failure.stderr
    );
    assert!(
        failure.stderr.contains("bound: request deadline"),
        "{}",
        failure.stderr
    );
}

#[test]
#[cfg(target_os = "linux")]
fn reported_target_group_is_exposed_and_killed_on_timeout() {
    let running = spawn(supervised_launcher_protocol_shell("sleep 30", 0.25)).expect("spawn");
    let target_pid = running.pid;

    assert_ne!(running.pgid, target_pid as i64);
    assert_eq!(
        unsafe { libc::getpgid(target_pid as libc::pid_t) } as i64,
        running.pgid
    );
    let result = running.wait();

    assert!(result.timed_out, "stderr: {}", result.stderr);
    assert_eq!(result.pid, target_pid);
    for _ in 0..1000 {
        if !is_alive(target_pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        !is_alive(target_pid),
        "reported target survived timeout cleanup"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn inherited_stdio_retains_supervised_target_identity_and_cleanup() {
    let mut request = supervised_launcher_protocol_shell("sleep 30", 0.25);
    request.limits = Some(SubprocessLimits {
        max_open_files: Some(64),
        max_stdout_bytes: None,
        max_stderr_bytes: None,
        ..SubprocessLimits::default()
    });
    let result = run_inherited_stdio(request);

    assert!(result.timed_out, "stderr: {}", result.stderr);
    assert_ne!(result.pid, 0);
    for _ in 0..1000 {
        if !is_alive(result.pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        !is_alive(result.pid),
        "inherited-stdio target survived supervised timeout cleanup"
    );
}

#[test]
fn inherited_stdio_refuses_captured_output_limits() {
    let mut request = sh(&["-c", "exit 0"]);
    request.limits = Some(SubprocessLimits {
        max_stdout_bytes: Some(1),
        ..SubprocessLimits::default()
    });

    let result = run_inherited_stdio(request);

    assert!(!result.success);
    assert!(result.stderr.contains("captured-output byte limits"));
}

#[test]
#[cfg(target_os = "linux")]
fn reported_target_exit_still_cleans_up_same_group_descendants() {
    let running = spawn(supervised_launcher_protocol_shell(
        "sleep 30 & printf %s $!",
        2.0,
    ))
    .expect("spawn");
    let target_pid = running.pid;
    let retained_pgid = running.pgid;

    let result = running.wait();

    assert!(result.success, "stderr: {}", result.stderr);
    assert_eq!(result.pid, target_pid);
    let background_pid: u32 = result.stdout.parse().expect("background pid");
    assert_ne!(retained_pgid, target_pid as i64);
    for _ in 0..1000 {
        if !is_alive(background_pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        !is_alive(background_pid),
        "same-group descendant survived after the reported target exited"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn malformed_launcher_status_fails_closed_and_kills_wrapper() {
    let status = supervised_launcher_status_pipe().expect("status pipe");
    let status_fd = status.writer_descriptor().unwrap() as i32;
    let wrapper_script = format!("printf 'not-json\\n' > /proc/self/fd/{status_fd}; sleep 30");
    let mut request = sh(&["-c", &wrapper_script]);
    request.envs = path_env();
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);

    let Err(result) = spawn(request) else {
        panic!("malformed trusted-launcher status must refuse the spawn");
    };

    assert!(
        result.stderr.contains("invalid JSON status document"),
        "{}",
        result.stderr
    );
}

#[test]
#[cfg(target_os = "linux")]
fn launcher_namespace_identity_fields_are_accepted_but_remain_closed() {
    let status = supervised_launcher_status_pipe().expect("status pipe");
    let status_fd = status.writer_descriptor().unwrap() as i32;
    let wrapper_script = format!(
        "sleep 30 & target=$!; printf '{{\"child-pid\":%s,\"ipc-namespace\":1,\"mnt-namespace\":2,\"net-namespace\":3,\"uts-namespace\":4}}\\n' \"$target\" > /proc/self/fd/{status_fd}; wait \"$target\""
    );
    let mut request = sh(&["-c", &wrapper_script]);
    request.envs = path_env();
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);

    let running = spawn(request).expect("known launcher status fields must be accepted");
    running.abort();

    let status = supervised_launcher_status_pipe().expect("status pipe");
    let status_fd = status.writer_descriptor().unwrap() as i32;
    let wrapper_script = format!(
        "printf '{{\"child-pid\":123,\"unexpected-namespace\":1}}\\n' > /proc/self/fd/{status_fd}"
    );
    let mut request = sh(&["-c", &wrapper_script]);
    request.envs = path_env();
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);
    let Err(result) = spawn(request) else {
        panic!("unknown launcher status fields must still fail closed");
    };
    assert!(result.stderr.contains("unknown field"), "{}", result.stderr);
}

#[test]
#[cfg(target_os = "linux")]
fn launcher_stderr_is_retained_when_status_closes_before_target_identity() {
    let status = supervised_launcher_status_pipe().expect("status pipe");
    let mut request = sh(&["-c", "printf 'backend setup failed\\n' >&2"]);
    request.envs = path_env();
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);

    let Err(result) = spawn(request) else {
        panic!("a launcher without target identity must refuse the spawn");
    };
    assert!(result.stderr.contains("status channel reached EOF"));
    assert!(
        result.stderr.contains("backend setup failed"),
        "{}",
        result.stderr
    );
}

#[test]
#[cfg(target_os = "linux")]
fn duplicate_launcher_status_keys_fail_closed() {
    let status = supervised_launcher_status_pipe().expect("status pipe");
    let status_fd = status.writer_descriptor().unwrap() as i32;
    let wrapper_script = format!(
        "printf '%s\\n' '{{\"child-pid\":123,\"child-pid\":124}}' > /proc/self/fd/{status_fd}; sleep 30"
    );
    let mut request = sh(&["-c", &wrapper_script]);
    request.envs = path_env();
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);

    let Err(result) = spawn(request) else {
        panic!("duplicate trusted-launcher status keys must refuse the spawn");
    };
    assert!(
        result.stderr.contains("duplicate JSON object key"),
        "{}",
        result.stderr
    );
}

#[test]
#[cfg(target_os = "linux")]
fn nested_duplicate_launcher_status_keys_fail_closed() {
    let status = supervised_launcher_status_pipe().expect("status pipe");
    let status_fd = status.writer_descriptor().unwrap() as i32;
    let wrapper_script = format!(
        "printf '%s\\n' '{{\"refused\":{{\"code\":\"one\",\"code\":\"two\"}}}}' > /proc/self/fd/{status_fd}; sleep 30"
    );
    let mut request = sh(&["-c", &wrapper_script]);
    request.envs = path_env();
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);

    let Err(result) = spawn(request) else {
        panic!("nested duplicate status keys must refuse the spawn");
    };
    assert!(
        result.stderr.contains("duplicate JSON object key"),
        "{}",
        result.stderr
    );
}

#[test]
#[cfg(target_os = "linux")]
fn typed_launcher_refusal_is_retained_without_starting_a_target() {
    let status = supervised_launcher_status_pipe().expect("status pipe");
    let status_fd = status.writer_descriptor().unwrap() as i32;
    let wrapper_script = format!(
        "printf '%s\\n' '{{\"refused\":{{\"code\":\"launch_refused\",\"message\":\"policy refused\",\"details\":{{}}}}}}' > /proc/self/fd/{status_fd}"
    );
    let mut request = sh(&["-c", &wrapper_script]);
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);

    let Err(result) = spawn(request) else {
        panic!("a launcher refusal must prevent target execution");
    };

    assert!(
        result.aborted_before_attachment.is_none(),
        "an ordinary launch has no held-target proof, regardless of its diagnostic"
    );

    assert_eq!(
        result.launcher_refusal.as_deref(),
        Some("{\"code\":\"launch_refused\",\"message\":\"policy refused\",\"details\":{}}")
    );
    assert!(
        result.stderr.contains("launcher refused"),
        "{}",
        result.stderr
    );
}

// ── spawn/wait split ───────────────────────────────────────────────────

#[test]
fn spawn_then_wait_returns_output() {
    let Ok(running) = spawn(sh(&["-c", "printf done"])) else {
        panic!("spawn failed");
    };
    let r = running.wait();
    assert!(r.success);
    assert_eq!(r.stdout, "done");
}

#[test]
fn spawned_process_is_alive_then_reaped() {
    let mut request = sh(&["-c", "sleep 1"]);
    request.envs = path_env();
    let Ok(running) = spawn(request) else {
        panic!("spawn failed");
    };
    let pid = running.pid;

    assert!(is_alive(pid), "process must be alive while running");

    let r = running.wait();
    assert!(r.success);

    // wait() reaps the child; wait by observation for the kernel to clear
    // the entry, bounded in seconds so a stalled runner does not fail it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while is_alive(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        !is_alive(pid),
        "process must be gone once wait has reaped it"
    );
}

// ── detached spawn ─────────────────────────────────────────────────────

#[test]
fn spawn_detached_writes_to_log_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log = tmp.path().join("out.log");

    spawn_detached(
        "/bin/sh",
        &["-c".to_string(), "printf detached-ok".to_string()],
        Some(log.to_str().unwrap()),
        &path_env(),
    )
    .expect("spawn detached");

    // Poll briefly for the detached child to run and flush into the log.
    let mut content = String::new();
    for _ in 0..500 {
        if let Ok(s) = std::fs::read_to_string(&log)
            && !s.is_empty()
        {
            content = s;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(content, "detached-ok");
}

#[test]
#[cfg(target_os = "linux")]
fn descriptor_rooted_executable_launch_does_not_claim_an_ambient_fixed_descriptor() {
    use std::os::fd::AsRawFd as _;

    // Reproduce the long-lived daemon condition that invalidated the former
    // fixed-fd lifecycle launch. Only descriptors opened by this test are
    // retained; an already-live fd 48 is left untouched.
    let mut occupied = Vec::new();
    while unsafe { libc::fcntl(48, libc::F_GETFD) } < 0 {
        occupied.push(std::fs::File::open("/dev/null").unwrap());
        assert!(
            occupied.len() < 128,
            "could not occupy the regression descriptor"
        );
    }
    assert!(unsafe { libc::fcntl(48, libc::F_GETFD) } >= 0);

    let shell = std::fs::read("/bin/sh").unwrap();
    let executable =
        sealed_executable_memfd(c"lillux-source-executable-test", &shell).expect("memfd");
    assert_ne!(executable.inherited_descriptor().unwrap(), 48);

    let mut request = SubprocessRequest {
        cmd: String::new(),
        argv0: Some("source-bound-sh".into()),
        args: vec!["-c".into(), "printf source-bound".into()],
        cwd: None,
        envs: Vec::new(),
        stdin_data: None,
        timeout: 30.0,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    };
    let coordinate = executable
        .bind_as_subprocess_executable_at_source(&mut request)
        .unwrap();
    assert_eq!(coordinate, executable.inherited_descriptor().unwrap());

    let result = run(request);
    assert!(result.success, "stderr: {}", result.stderr);
    assert_eq!(result.stdout, "source-bound");

    let log_root = tempfile::tempdir().unwrap();
    let log = log_root.path().join("detached.log");
    spawn_detached_from_executable(
        &executable,
        &["-c".into(), "printf detached-source-bound".into()],
        Some(log.to_str().unwrap()),
        &[],
    )
    .unwrap();
    let mut output = String::new();
    for _ in 0..500 {
        if let Ok(value) = std::fs::read_to_string(&log)
            && !value.is_empty()
        {
            output = value;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(output, "detached-source-bound");

    // Keep the test-owned occupancy handles live through both launches.
    assert!(occupied.iter().all(|file| file.as_raw_fd() >= 0));
}

// ── liveness / termination on unused PIDs ──────────────────────────────

#[test]
fn is_alive_false_for_unused_pid() {
    // Well above any Linux pid_max (default 4194304) yet inside the i32
    // range `kill(2)` accepts as a plain PID, so it resolves to ESRCH.
    assert!(!is_alive(2_000_000_000));
}

#[test]
fn kill_reports_already_dead_for_unused_pid() {
    let method = kill(2_000_000_000, 0.1).expect("kill");
    assert_eq!(method, "already_dead");
}

#[test]
fn cooperative_child_termination_sends_sigterm_without_escalation() {
    use std::os::unix::process::ExitStatusExt as _;

    struct ChildCleanup(std::process::Child);
    impl Drop for ChildCleanup {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut child = ChildCleanup(
        std::process::Command::new("/bin/sh")
            .args(["-c", "while :; do :; done"])
            .spawn()
            .expect("spawn cooperative-termination fixture"),
    );
    let authority =
        CooperativeChildTermination::for_child(&child.0).expect("pin exact child identity");

    let pending = authority
        .request()
        .expect("request cooperative termination");
    let status = child.0.wait().expect("reap terminated child");

    assert_eq!(status.signal(), Some(libc::SIGTERM));
    assert!(pending.has_exited().expect("observe exact child exit"));
}

#[test]
fn cooperative_child_termination_exposes_natural_exit_without_forcing_it() {
    use std::io::BufRead as _;

    struct ChildCleanup(std::process::Child);
    impl Drop for ChildCleanup {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut child = ChildCleanup(
        std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "trap 'sleep 0.25; exit 0' TERM; echo ready; while :; do :; done",
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn delayed cooperative-termination fixture"),
    );
    let mut ready = String::new();
    std::io::BufReader::new(child.0.stdout.take().expect("fixture stdout"))
        .read_line(&mut ready)
        .expect("read fixture readiness");
    assert_eq!(ready, "ready\n");
    let authority =
        CooperativeChildTermination::for_child(&child.0).expect("pin exact child identity");

    let started = std::time::Instant::now();
    let pending = authority
        .request()
        .expect("request delayed cooperative termination");
    assert!(
        !pending
            .has_exited()
            .expect("observe live terminating child")
    );
    std::thread::sleep(std::time::Duration::from_millis(75));
    assert!(!pending.has_exited().expect("preserve cooperative grace"));
    child.0.wait().expect("reap cooperatively terminated child");

    assert!(started.elapsed() >= std::time::Duration::from_millis(200));
    assert!(pending.has_exited().expect("observe natural child exit"));
}

/// A launcher that starts a long-lived target, reports its pid, then writes
/// `status_lines` (shell `printf` formats, one per entry) to the status
/// channel and exits with `exit_code`, after printing `stderr_text`.
#[cfg(target_os = "linux")]
fn launcher_with_post_pid_lines(
    status_lines: &[&str],
    exit_code: i32,
    stderr_text: &str,
    pid_file: &std::path::Path,
) -> SubprocessRequest {
    let status = supervised_launcher_status_pipe().expect("status pipe");
    let status_fd = status.writer_descriptor().unwrap() as i32;
    let mut writes = String::new();
    for line in status_lines {
        writes.push_str(&format!(
            "printf '%s\\n' '{line}' > /proc/self/fd/{status_fd}; "
        ));
    }
    let script = format!(
        "sleep 30 & target=$!; echo $target > {pid}; \
         printf '{{\"child-pid\":%s}}\\n' \"$target\" > /proc/self/fd/{status_fd}; \
         {writes}echo '{stderr_text}' >&2; exit {exit_code}",
        pid = pid_file.display()
    );
    let mut request = sh(&["-c", &script]);
    request.envs = path_env();
    request.timeout = 20.0;
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);
    request
}

#[cfg(target_os = "linux")]
fn post_pid_run(
    status_lines: &[&str],
    exit_code: i32,
    stderr_text: &str,
) -> (lillux::SubprocessResult, u32) {
    let directory = std::env::temp_dir().join(format!(
        "lillux-post-pid-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let pid_file = directory.join("target.pid");
    let running = spawn(launcher_with_post_pid_lines(
        status_lines,
        exit_code,
        stderr_text,
        &pid_file,
    ))
    .unwrap_or_else(|failure| panic!("the launch must start: {}", failure.stderr));
    let result = running.wait();
    let target: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    (result, target)
}

#[cfg(target_os = "linux")]
fn process_is_gone(pid: u32) -> bool {
    for _ in 0..100 {
        if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    false
}

const POST_PID_REFUSAL: &str =
    "{\"refused\":{\"code\":\"launch_refused\",\"message\":\"sandbox setup failed\"}}";

#[test]
#[cfg(target_os = "linux")]
fn a_refusal_after_the_pid_is_the_launch_refusal_and_the_target_is_gone() {
    let (result, target) = post_pid_run(&[POST_PID_REFUSAL], 126, "");
    let refusal = result.launcher_refusal.expect("the refusal is carried");
    let value: serde_json::Value = serde_json::from_str(&refusal).unwrap();
    assert_eq!(value["message"], "sandbox setup failed");
    assert_eq!(value["details"]["stage"], "after_target_pid");
    assert!(!result.success);
    assert!(
        process_is_gone(target),
        "the refused target {target} is still running"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn the_classification_reads_neither_the_exit_status_nor_stderr() {
    // A refusal on the status channel with a clean exit and calm stderr.
    let (result, _) = post_pid_run(&[POST_PID_REFUSAL], 0, "all well");
    assert!(result.launcher_refusal.is_some());
    assert!(!result.success);
    // Misleading exit status and stderr with nothing on the status channel.
    let (result, _) = post_pid_run(&[], 126, "launch_refused: sandbox setup failed");
    assert!(result.launcher_refusal.is_none());
    assert_eq!(result.exit_code, 126);
}

#[test]
#[cfg(target_os = "linux")]
fn a_target_that_prints_the_refusal_bytes_stays_a_run_failure() {
    let status = supervised_launcher_status_pipe().expect("status pipe");
    let status_fd = status.writer_descriptor().unwrap() as i32;
    let script = format!(
        "/bin/sh -c 'printf \"%s\\n\" \"$1\"; exit 126' ryeos-target '{POST_PID_REFUSAL}' & \
         target=$!; printf '{{\"child-pid\":%s}}\\n' \"$target\" > /proc/self/fd/{status_fd}; \
         wait \"$target\""
    );
    let mut request = sh(&["-c", &script]);
    request.envs = path_env();
    request.timeout = 20.0;
    request.inherited_fds.push(status.writer);
    request.supervised_status = Some(status.reader);
    let result = spawn(request)
        .unwrap_or_else(|failure| panic!("the launch must start: {}", failure.stderr))
        .wait();
    assert!(result.stdout.contains("launch_refused"));
    assert!(result.launcher_refusal.is_none());
    assert_eq!(result.exit_code, 126);
}

#[test]
#[cfg(target_os = "linux")]
fn a_line_outside_the_grammar_after_the_pid_is_a_refusal_of_its_own() {
    let (result, target) = post_pid_run(&["not json at all"], 0, "");
    let refusal = result.launcher_refusal.expect("the violation is a refusal");
    let value: serde_json::Value = serde_json::from_str(&refusal).unwrap();
    assert_eq!(value["code"], "launch_refused");
    assert!(
        value["message"]
            .as_str()
            .unwrap()
            .contains("status protocol violation")
    );
    assert!(!result.success);
    assert!(process_is_gone(target));
}
