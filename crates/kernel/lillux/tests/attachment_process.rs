#![cfg(target_os = "linux")]

use std::time::Duration;

use lillux::{
    ExactExclusiveFileLock, SubprocessLimits, SubprocessRequest, is_alive, spawn,
    spawn_awaiting_attachment, supervised_launcher_attachment_status_pipe,
    supervised_launcher_status_pipe, try_retain_fork_sensitive_descriptors,
};

fn shell(script: String) -> SubprocessRequest {
    SubprocessRequest {
        cmd: "/bin/sh".to_string(),
        argv0: None,
        args: vec!["-c".to_string(), script],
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

#[test]
fn direct_target_cannot_execute_before_attachment_release() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("executed");
    let pending =
        spawn_awaiting_attachment(shell(format!("printf executed > {}", marker.display())))
            .expect("spawn awaiting attachment");

    std::thread::sleep(Duration::from_millis(100));
    assert!(
        !marker.exists(),
        "target executed before attachment release"
    );
    assert_eq!(pending.pid() as i64, pending.pgid());
    let pending_pid = pending.pid();

    let running = pending
        .release_after_attachment()
        .expect("release after attachment");
    let result = running.wait();
    assert!(result.success, "stderr: {}", result.stderr);
    assert_eq!(result.pid, pending_pid);
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "executed");
}

#[test]
fn abort_pending_direct_target_never_executes_and_reaps() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("executed");
    let pending =
        spawn_awaiting_attachment(shell(format!("printf executed > {}", marker.display())))
            .expect("spawn awaiting attachment");
    let pid = pending.pid();

    let aborted = pending.abort_and_reap().expect("abort and reap");
    assert_eq!(aborted.pid, pid);
    assert!(!marker.exists(), "aborted target executed");
    assert!(!is_alive(pid), "aborted target was not reaped");
}

#[test]
fn pending_direct_target_keeps_the_exact_initiating_parent() {
    let pending =
        spawn_awaiting_attachment(shell("exit 0".to_string())).expect("spawn awaiting attachment");
    let status = std::fs::read_to_string(format!("/proc/{}/status", pending.pid()))
        .expect("read pending target status");
    let parent_pid = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .and_then(|value| value.trim().parse::<u32>().ok())
        .expect("pending target PPid");
    assert_eq!(parent_pid, std::process::id());
    pending.abort_and_reap().expect("abort and reap");
}

#[test]
fn dropping_pending_direct_target_never_executes_and_reaps() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("executed");
    let pending =
        spawn_awaiting_attachment(shell(format!("printf executed > {}", marker.display())))
            .expect("spawn awaiting attachment");
    let pid = pending.pid();

    drop(pending);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while is_alive(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!marker.exists(), "dropped pending target executed");
    assert!(!is_alive(pid), "dropped pending target was not reaped");
}

#[test]
fn direct_setup_failure_returns_no_pending_process() {
    let mut request = shell("exit 0".to_string());
    request.cwd = Some("/definitely/not/a/real/lillux-working-directory".to_string());

    let error = match spawn_awaiting_attachment(request) {
        Ok(pending) => {
            pending.abort_and_reap().expect("abort unexpected process");
            panic!("invalid cwd must fail before returning a pending process")
        }
        Err(error) => error,
    };
    assert!(error.stderr.contains("open cwd"), "{}", error.stderr);
}

#[test]
fn exec_failure_is_reported_by_release_transition() {
    let request = SubprocessRequest {
        cmd: "/definitely/not/a/real/lillux-executable".to_string(),
        argv0: None,
        args: vec![],
        cwd: None,
        envs: vec![],
        stdin_data: None,
        timeout: 30.0,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    };
    let pending = spawn_awaiting_attachment(request).expect("child reaches final pre-exec hold");
    let error = match pending.release_after_attachment() {
        Ok(running) => {
            running.abort();
            panic!("exec must fail after release")
        }
        Err(error) => error,
    };

    assert_eq!(error.phase, "exec after attachment release");
    assert!(error.result.stderr.contains("Failed to spawn"));
    // Lillux's own statement: the target never executed, at exec, ENOENT.
    let statement = error
        .target_not_executed()
        .expect("a failed exec after release is a target never executed");
    assert_eq!(statement.stage, lillux::LinuxSandboxLaunchStage::Exec);
    assert_eq!(statement.errno, 2);
    assert!(!statement.diagnostic.chars().any(char::is_control));
}

#[test]
fn a_target_that_executes_and_then_fails_by_itself_is_not_a_not_executed_launch() {
    // The shell executes; its inner command is missing, so it exits 127 by
    // itself. That is the target's own failure, never a spawn failure.
    let request = shell("/definitely/not/a/real/lillux-inner-command".to_string());
    let pending = spawn_awaiting_attachment(request).expect("child reaches final pre-exec hold");
    let running = match pending.release_after_attachment() {
        Ok(running) => running,
        Err(error) => panic!("an executable target must release: {error}"),
    };
    let result = running.wait();
    assert_eq!(result.exit_code, 127, "{}", result.stderr);
    assert!(
        result.target_not_executed.is_none(),
        "{:?}",
        result.target_not_executed
    );
}

#[test]
fn attachment_deadline_expiry_fails_closed() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("executed");
    let mut request = shell(format!("printf executed > {}", marker.display()));
    // Leave enough setup budget for other attachment tests to exercise the
    // process-wide fork barrier concurrently; expiry is asserted after this
    // call returns, at the held target boundary.
    request.timeout = 0.5;
    let pending = spawn_awaiting_attachment(request).expect("spawn awaiting attachment");
    let pid = pending.pid();
    std::thread::sleep(Duration::from_millis(550));

    let error = match pending.release_after_attachment() {
        Ok(running) => {
            running.abort();
            panic!("expired attachment must not release")
        }
        Err(error) => error,
    };
    assert!(error.result.stderr.contains("deadline expired"));
    assert!(!marker.exists(), "expired target executed");
    assert!(!is_alive(pid), "expired target was not reaped");
}

#[test]
fn supervised_target_uses_the_same_typed_attachment_transition() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("executed");
    let pipe = supervised_launcher_attachment_status_pipe().expect("attachment status pipe");
    let status_fd = pipe.writer_descriptor().unwrap() as i32;
    let release_reader = pipe
        .attachment_release_reader
        .inherited_descriptor()
        .unwrap();
    let script = format!(
        "(/bin/dd bs=1 count=1 < /proc/self/fd/{release_reader} >/dev/null 2>&1; printf executed > {}) & target=$!; printf '{{\"child-pid\":%s}}\\n' \"$target\" > /proc/self/fd/{status_fd}; wait \"$target\"",
        marker.display()
    );
    let mut request = shell(script);
    request.envs = vec![("PATH".to_string(), "/usr/bin:/bin".to_string())];
    request.inherited_fds.push(pipe.writer);
    request.inherited_fds.push(pipe.attachment_release_reader);
    request
        .inherited_fds
        .push(pipe.attachment_release_keepalive_writer);
    request.supervised_status = Some(pipe.reader);

    let pending = spawn_awaiting_attachment(request).expect("supervised pending target");
    assert_ne!(pending.pid() as i64, pending.pgid());
    std::thread::sleep(Duration::from_millis(100));
    assert!(!marker.exists(), "supervised target crossed its hold early");

    let running = pending
        .release_after_attachment()
        .expect("release supervised target");
    let result = running.wait();
    assert!(result.success, "stderr: {}", result.stderr);
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "executed");
}

#[test]
fn normal_spawn_rejects_an_attachment_bearing_supervisor() {
    let pipe = supervised_launcher_attachment_status_pipe().expect("attachment status pipe");
    let mut request = shell("exit 0".to_string());
    request.inherited_fds.push(pipe.writer);
    request.inherited_fds.push(pipe.attachment_release_reader);
    request
        .inherited_fds
        .push(pipe.attachment_release_keepalive_writer);
    request.supervised_status = Some(pipe.reader);

    let error = match spawn(request) {
        Ok(running) => {
            running.abort();
            panic!("normal spawn must reject an attachment-bearing supervisor")
        }
        Err(error) => error,
    };
    assert!(
        error.stderr.contains("spawn_awaiting_attachment"),
        "{}",
        error.stderr
    );
}

#[test]
fn held_launcher_setup_failures_return_exact_cleanup_proof() {
    for response in [
        Some(r#"{"refused":{"code":"launch_refused","message":"fixture refusal"}}"#),
        Some("invalid-json"),
        Some(r#"{"child-pid":0}"#),
        None,
    ] {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("executed");
        let pipe = supervised_launcher_attachment_status_pipe().unwrap();
        let status_fd = pipe.writer_descriptor().unwrap();
        let report = response.map_or_else(String::new, |document| {
            format!("printf '%s\\n' '{document}' > /proc/self/fd/{status_fd};")
        });
        let mut request = shell(format!(
            "{report} /bin/sleep 30; printf unexpected > {}",
            marker.display()
        ));
        request.timeout = if response.is_none() { 0.2 } else { 5.0 };
        request.inherited_fds.push(pipe.writer);
        request.inherited_fds.push(pipe.attachment_release_reader);
        request
            .inherited_fds
            .push(pipe.attachment_release_keepalive_writer);
        request.supervised_status = Some(pipe.reader);
        let Err(result) = spawn_awaiting_attachment(request) else {
            panic!("invalid setup must not return a releasable process");
        };
        let proof = result
            .aborted_before_attachment
            .expect("checked group cleanup");
        assert!(proof.pid > 0);
        assert_eq!(i64::from(proof.pid), proof.pgid);
        assert!(!is_alive(proof.pid), "owned launcher was not reaped");
        assert!(!marker.exists());
    }
}

#[test]
fn attachment_spawn_rejects_supervision_without_a_target_boundary() {
    let pipe = supervised_launcher_status_pipe().expect("status pipe");
    let mut request = shell("exit 0".to_string());
    request.inherited_fds.push(pipe.writer);
    request.supervised_status = Some(pipe.reader);

    let error = match spawn_awaiting_attachment(request) {
        Ok(pending) => {
            pending
                .abort_and_reap()
                .expect("abort unexpected pending target");
            panic!("attachment spawn must reject a supervisor without a target boundary")
        }
        Err(error) => error,
    };
    assert!(
        error
            .stderr
            .contains("omitted its required target attachment boundary"),
        "{}",
        error.stderr
    );
}

#[test]
fn direct_attachment_preserves_exact_environment_and_cwd() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut request = shell("printf '%s:%s' \"$EXACT\" \"$PWD\" > observed".to_string());
    request.cwd = Some(temp.path().to_string_lossy().into_owned());
    request.envs = vec![("EXACT".to_string(), "authority".to_string())];

    let pending = spawn_awaiting_attachment(request).expect("spawn awaiting attachment");
    let running = pending
        .release_after_attachment()
        .expect("release after attachment");
    let result = running.wait();
    assert!(result.success, "stderr: {}", result.stderr);
    assert_eq!(
        std::fs::read_to_string(temp.path().join("observed")).unwrap(),
        format!("authority:{}", temp.path().display())
    );
}

#[test]
fn direct_attachment_preserves_limits_and_exact_identity_after_exec() {
    let mut request =
        shell("printf '%s %s %s' \"$$\" \"$(ps -o pgid= -p $$)\" \"$(ulimit -n)\"".to_string());
    request.envs = vec![("PATH".to_string(), "/usr/bin:/bin".to_string())];
    request.limits = Some(SubprocessLimits {
        max_open_files: Some(64),
        ..SubprocessLimits::default()
    });

    let pending = spawn_awaiting_attachment(request).expect("spawn awaiting attachment");
    let pid = pending.pid();
    let pgid = pending.pgid();
    let result = pending
        .release_after_attachment()
        .expect("release after attachment")
        .wait();
    assert!(result.success, "stderr: {}", result.stderr);
    let observed = result
        .stdout
        .split_ascii_whitespace()
        .map(str::parse::<i64>)
        .collect::<Result<Vec<_>, _>>()
        .expect("numeric identity and limit output");
    assert_eq!(observed, vec![i64::from(pid), pgid, 64]);
}

#[test]
fn concurrent_attachment_boundaries_release_only_their_own_targets() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut pending = Vec::new();
    for index in 0..12 {
        let marker = temp.path().join(format!("executed-{index}"));
        let process =
            spawn_awaiting_attachment(shell(format!("printf executed > {}", marker.display())))
                .expect("concurrent spawn awaiting attachment");
        pending.push((index, marker, process));
    }

    std::thread::sleep(Duration::from_millis(100));
    assert!(pending.iter().all(|(_, marker, _)| !marker.exists()));
    for (index, marker, process) in pending {
        if index % 2 == 0 {
            let result = process
                .release_after_attachment()
                .expect("release selected target")
                .wait();
            assert!(result.success, "stderr: {}", result.stderr);
            assert!(marker.exists(), "released target did not execute");
        } else {
            process.abort_and_reap().expect("abort unselected target");
            assert!(!marker.exists(), "one release crossed into another target");
        }
    }
}

#[test]
fn direct_fork_waits_for_fork_sensitive_descriptor_scopes() {
    let lease = try_retain_fork_sensitive_descriptors().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let pending = spawn_awaiting_attachment(shell("exit 0".to_string()))
            .expect("spawn after descriptor scope quiesces");
        sender.send(pending).expect("publish pending process");
    });

    assert!(
        receiver.recv_timeout(Duration::from_millis(100)).is_err(),
        "direct child forked while fork-sensitive descriptors were retained"
    );
    drop(lease);

    let pending = receiver
        .recv_timeout(Duration::from_secs(30))
        .expect("direct fork resumes after descriptor scope");
    pending.abort_and_reap().expect("abort held test target");
    worker.join().expect("spawn worker");
}

#[test]
fn direct_fork_fails_loudly_for_same_thread_descriptor_scope() {
    let lease = try_retain_fork_sensitive_descriptors().unwrap();
    let error = match spawn_awaiting_attachment(shell("exit 0".to_string())) {
        Ok(pending) => {
            pending.abort_and_reap().expect("abort unexpected process");
            panic!("same-owner fork-sensitive scope must not wait on itself")
        }
        Err(error) => error,
    };
    assert!(
        error
            .stderr
            .contains("calling thread retains fork-sensitive descriptor authority"),
        "{}",
        error.stderr
    );
    drop(lease);
}

#[test]
fn held_attachment_child_does_not_retain_exact_operational_lock() {
    let temp = tempfile::tempdir().expect("tempdir");
    let lock_path = temp.path().join("operator.lock");
    let lock = ExactExclusiveFileLock::acquire(&lock_path).expect("exact lock");

    let pending = spawn_awaiting_attachment(shell("exit 0".to_string()))
        .expect("spawn held attachment child");
    drop(lock);

    let reacquired = ExactExclusiveFileLock::acquire_existing_read_only(&lock_path)
        .expect("held pre-exec child must not retain the parent's exact lock");
    drop(reacquired);
    pending.abort_and_reap().expect("abort held test target");
}

#[test]
fn simultaneous_attachment_forks_keep_release_authority_per_child() {
    const CHILDREN: usize = 8;
    let start = std::sync::Arc::new(std::sync::Barrier::new(CHILDREN));
    let (sender, receiver) = std::sync::mpsc::channel();
    let workers = (0..CHILDREN)
        .map(|_| {
            let start = std::sync::Arc::clone(&start);
            let sender = sender.clone();
            std::thread::spawn(move || {
                start.wait();
                let pending = spawn_awaiting_attachment(shell("exit 0".to_string()))
                    .expect("simultaneous attachment fork");
                sender.send(pending).expect("publish pending process");
            })
        })
        .collect::<Vec<_>>();
    drop(sender);

    let pending = receiver.into_iter().collect::<Vec<_>>();
    assert_eq!(pending.len(), CHILDREN);
    for process in pending {
        process
            .abort_and_reap()
            .expect("each held child retains independent abort authority");
    }
    for worker in workers {
        worker.join().expect("simultaneous spawn worker");
    }
}

#[test]
fn released_target_timeout_still_terminates_its_process_group() {
    let temp = tempfile::tempdir().expect("tempdir");
    let background_pid = temp.path().join("background-pid");
    let mut request = shell(format!(
        "sleep 30 & child=$!; printf '%s' \"$child\" > {}; wait \"$child\"",
        background_pid.display()
    ));
    request.timeout = 0.2;
    let pending = spawn_awaiting_attachment(request).expect("spawn awaiting attachment");
    let result = pending
        .release_after_attachment()
        .expect("release after attachment")
        .wait();
    assert!(
        result.timed_out,
        "target did not retain its request timeout"
    );
    let child_pid = std::fs::read_to_string(background_pid)
        .expect("background pid")
        .parse::<u32>()
        .expect("numeric background pid");
    assert!(
        has_ended_within(child_pid, MEMBER_END_DEADLINE),
        "timed-out group member survived cleanup"
    );
}

/// A killed group member whose shell parent died is reparented and stays a
/// zombie until its new parent reaps it, and a signal-0 probe still finds a
/// zombie. Its end is therefore observed by a bounded poll, not one probe.
const MEMBER_END_DEADLINE: Duration = Duration::from_secs(10);

fn has_ended_within(pid: u32, deadline: Duration) -> bool {
    let deadline = std::time::Instant::now() + deadline;
    while is_alive(pid) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

#[test]
fn a_member_that_outlives_cleanup_is_still_reported_alive() {
    let mut survivor = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn survivor");
    let ended = has_ended_within(survivor.id(), Duration::from_millis(300));
    survivor.kill().expect("kill survivor");
    survivor.wait().expect("reap survivor");
    assert!(!ended, "a running process was reported ended");
}

#[test]
fn supervised_output_overflow_before_release_fails_closed() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("executed");
    let pipe = supervised_launcher_attachment_status_pipe().expect("attachment status pipe");
    let status_fd = pipe.writer_descriptor().unwrap() as i32;
    let release_reader = pipe
        .attachment_release_reader
        .inherited_descriptor()
        .unwrap();
    let script = format!(
        "(/bin/dd bs=1 count=1 < /proc/self/fd/{release_reader} >/dev/null 2>&1; printf executed > {}) & target=$!; printf '{{\"child-pid\":%s}}\\n' \"$target\" > /proc/self/fd/{status_fd}; /bin/dd if=/dev/zero bs=1024 count=4 2>/dev/null; wait \"$target\"",
        marker.display()
    );
    let mut request = shell(script);
    request.envs = vec![("PATH".to_string(), "/usr/bin:/bin".to_string())];
    request.limits = Some(SubprocessLimits {
        max_stdout_bytes: Some(16),
        ..SubprocessLimits::default()
    });
    request.inherited_fds.push(pipe.writer);
    request.inherited_fds.push(pipe.attachment_release_reader);
    request
        .inherited_fds
        .push(pipe.attachment_release_keepalive_writer);
    request.supervised_status = Some(pipe.reader);

    let pending = spawn_awaiting_attachment(request).expect("supervised pending target");
    let pid = pending.pid();
    // Release only once the launcher's overflow has been captured: the claim
    // is that an overflow seen before release refuses it.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !pending.launcher_output_exceeded() {
        assert!(
            std::time::Instant::now() < deadline,
            "the launcher's output overflow was never captured"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let error = match pending.release_after_attachment() {
        Ok(running) => {
            running.abort();
            panic!("overflowed launcher output must prevent target release")
        }
        Err(error) => error,
    };
    assert!(error.result.stderr.contains("output exceeded"));
    assert!(!marker.exists(), "overflowed supervised target executed");
    // The refusal returns once cleanup has signalled the target; its exit is
    // observed a moment later on a busy host, so wait for it as the sibling
    // tests do instead of reading it once.
    let waited = std::time::Instant::now();
    let deadline = waited + Duration::from_secs(10);
    while is_alive(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !is_alive(pid),
        "overflowed supervised target survived cleanup after {:?}",
        waited.elapsed()
    );
}

#[test]
fn attachment_parent_death_fixture() {
    let Ok(marker) = std::env::var("LILLUX_ATTACHMENT_PARENT_DEATH_MARKER") else {
        return;
    };
    let pid_file = std::env::var("LILLUX_ATTACHMENT_PARENT_DEATH_PID").expect("pid file");
    let pending = spawn_awaiting_attachment(shell(format!("printf executed > {marker}")))
        .expect("spawn parent-death fixture");
    std::fs::write(pid_file, pending.pid().to_string()).expect("publish held child pid");
    // Deliberately bypass Rust destructors. The held child's temporary
    // PR_SET_PDEATHSIG must make process death fail closed on its own.
    std::process::exit(0);
}

#[test]
fn direct_parent_death_kills_unreleased_target() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("executed");
    let pid_file = temp.path().join("pid");
    let status = std::process::Command::new(std::env::current_exe().expect("current test binary"))
        .args(["--exact", "attachment_parent_death_fixture", "--nocapture"])
        .env("LILLUX_ATTACHMENT_PARENT_DEATH_MARKER", &marker)
        .env("LILLUX_ATTACHMENT_PARENT_DEATH_PID", &pid_file)
        .status()
        .expect("run parent-death fixture");
    assert!(status.success());
    let pid = std::fs::read_to_string(&pid_file)
        .expect("fixture pid")
        .parse::<u32>()
        .expect("numeric fixture pid");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while is_alive(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!is_alive(pid), "held target survived its parent process");
    assert!(!marker.exists(), "held target executed after parent death");
}
