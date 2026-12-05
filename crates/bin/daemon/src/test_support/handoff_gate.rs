use std::io::Read as _;

use super::*;

/// Parent-controlled, one-shot pause after the scoped attempt is durable but
/// before the START request can register a live child. Unlike a crash gate,
/// this permits a concurrent exact-owner RESUME to exercise the wait race.
#[cfg(all(unix, feature = "handoff-test-support"))]
pub struct ScopedReservedAttemptGate {
    channel: lillux::InheritedDuplexChannel,
}

#[cfg(all(unix, feature = "handoff-test-support"))]
impl ScopedReservedAttemptGate {
    pub fn pair() -> anyhow::Result<(Self, lillux::InheritedDuplexChannelChildAuthority)> {
        let (channel, child) = lillux::inherited_duplex_channel_pair()
            .map_err(anyhow::Error::msg)
            .context("create scoped reserved-attempt gate channel")?;
        Ok((Self { channel }, child))
    }

    pub fn attach(
        command: &mut Command,
        child: lillux::InheritedDuplexChannelChildAuthority,
    ) -> anyhow::Result<()> {
        command.arg("--scoped-reserved-attempt-gate");
        child
            .bind_to_command(
                command.as_std_mut(),
                ryeos_app::scoped_producer_start::test_support::RESERVED_ATTEMPT_GATE_FD_ENV,
            )
            .map_err(anyhow::Error::msg)
            .context("bind scoped reserved-attempt gate to daemon")
    }

    pub async fn wait_reached(&mut self) -> anyhow::Result<serde_json::Value> {
        let mut channel = self.channel.try_clone()?;
        let record = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
            let deadline = lillux::time::MonotonicDeadline::after(Duration::from_secs(180));
            let mut bounded = channel.with_deadline(deadline);
            let mut record = Vec::with_capacity(256);
            for _ in 0..=512 {
                let mut byte = [0u8; 1];
                bounded.read_exact(&mut byte)?;
                if byte[0] == b'\n' {
                    return Ok(record);
                }
                record.push(byte[0]);
            }
            anyhow::bail!("scoped reserved-attempt gate evidence exceeds 512 bytes")
        })
        .await
        .context("join scoped reserved-attempt gate reader")??;
        let evidence: serde_json::Value = serde_json::from_slice(&record)?;
        anyhow::ensure!(
            evidence["schema"] == "ryeos.scoped_reserved_attempt_gate.v1",
            "scoped reserved-attempt gate returned wrong schema"
        );
        Ok(evidence)
    }

    pub fn release(&mut self) -> anyhow::Result<()> {
        use std::io::Write as _;

        let deadline = lillux::time::MonotonicDeadline::after(Duration::from_secs(5));
        self.channel.with_deadline(deadline).write_all(b"R")?;
        Ok(())
    }
}

/// Parent end of the feature-only handoff crash gate.
///
/// The daemon writes closed evidence naming the exact durable boundary and
/// live operation identity to an inherited Lillux channel, then parks the
/// request thread. Once this reader validates that record, the test can
/// SIGKILL the whole daemon with no Rust unwinding or guard cleanup. That makes
/// the restart evidence equivalent to a process crash, not an in-process
/// injected error or a post-restart reconstruction.
#[cfg(all(unix, feature = "handoff-test-support"))]
pub struct HandoffCrashGate {
    expected: ryeos_app::worker_handoff::test_support::HandoffCrashBoundary,
    reader: Option<lillux::InheritedDuplexChannel>,
}

#[cfg(all(unix, feature = "handoff-test-support"))]
impl HandoffCrashGate {
    fn pair(
        expected: ryeos_app::worker_handoff::test_support::HandoffCrashBoundary,
    ) -> anyhow::Result<(Self, lillux::InheritedDuplexChannelChildAuthority)> {
        let (reader, writer) = lillux::inherited_duplex_channel_pair()
            .map_err(anyhow::Error::msg)
            .context("create handoff crash gate channel")?;
        Ok((
            Self {
                expected,
                reader: Some(reader),
            },
            writer,
        ))
    }

    fn attach_writer(
        command: &mut Command,
        writer: lillux::InheritedDuplexChannelChildAuthority,
        boundary: ryeos_app::worker_handoff::test_support::HandoffCrashBoundary,
    ) -> anyhow::Result<()> {
        command
            .arg("--handoff-phase-cut-boundary")
            .arg(boundary.as_str());
        writer
            .bind_to_command(
                command.as_std_mut(),
                ryeos_app::worker_handoff::test_support::HANDOFF_PHASE_CUT_FD_ENV,
            )
            .map_err(anyhow::Error::msg)
            .context("bind handoff crash gate channel to daemon")
    }

    /// Wait until the child has durably crossed the configured boundary.
    pub async fn wait_reached(
        &mut self,
    ) -> anyhow::Result<ryeos_app::worker_handoff::test_support::HandoffPhaseCutEvidence> {
        let mut reader = self
            .reader
            .take()
            .context("handoff crash gate was already consumed")?;
        let observed = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
                let mut record = Vec::with_capacity(513);
                for _ in 0..=512 {
                    let mut byte = [0u8; 1];
                    reader
                        .read_exact(&mut byte)
                        .context("read handoff phase-cut evidence")?;
                    if byte[0] == b'\n' {
                        return Ok(record);
                    }
                    record.push(byte[0]);
                }
                anyhow::bail!("handoff phase-cut evidence exceeds 512 bytes")
            }),
        )
        .await
        .context("timed out waiting for handoff crash boundary")?
        .context("join handoff crash gate reader")??;
        let evidence: ryeos_app::worker_handoff::test_support::HandoffPhaseCutEvidence =
            serde_json::from_slice(&observed).context("decode handoff phase-cut evidence")?;
        evidence.validate()?;
        anyhow::ensure!(
            evidence.boundary == self.expected,
            "handoff crash gate expected `{}` but observed `{}`",
            self.expected,
            evidence.boundary
        );
        Ok(evidence)
    }
}

impl DaemonHarness {
    /// Spawn a fast-fixture daemon with one exact handoff crash boundary
    /// connected to the parent over an inherited Unix stream.
    ///
    /// This helper only exists in the explicit test-support build. The caller
    /// waits for [`HandoffCrashGate::wait_reached`], SIGKILLs this harness, and
    /// then uses [`respawn_with`] without a gate to exercise normal recovery.
    #[cfg(all(unix, feature = "handoff-test-support"))]
    pub async fn start_fast_with_handoff_crash_gate<S>(
        plant: S,
        boundary: ryeos_app::worker_handoff::test_support::HandoffCrashBoundary,
    ) -> anyhow::Result<(Self, fast_fixture::FastFixture, HandoffCrashGate)>
    where
        S: FnOnce(&Path, &Path, &fast_fixture::FastFixture) -> anyhow::Result<()>,
    {
        let (gate, writer) = HandoffCrashGate::pair(boundary)?;
        let (harness, fixture) = Self::start_fast_with(plant, move |command| {
            HandoffCrashGate::attach_writer(command, writer, boundary)
                .expect("bind handoff crash gate to daemon");
        })
        .await?;
        Ok((harness, fixture, gate))
    }

    /// Spawn a signed fast-fixture daemon with a releaseable gate at the
    /// committed scoped-child reservation, for same-daemon START/RESUME races.
    #[cfg(all(unix, feature = "handoff-test-support"))]
    pub async fn start_fast_with_scoped_reserved_attempt_gate<S>(
        plant: S,
    ) -> anyhow::Result<(Self, fast_fixture::FastFixture, ScopedReservedAttemptGate)>
    where
        S: FnOnce(&Path, &Path, &fast_fixture::FastFixture) -> anyhow::Result<()>,
    {
        let (gate, child) = ScopedReservedAttemptGate::pair()?;
        let (harness, fixture) = Self::start_fast_with(plant, move |command| {
            ScopedReservedAttemptGate::attach(command, child)
                .expect("bind scoped reserved-attempt gate to daemon");
        })
        .await?;
        Ok((harness, fixture, gate))
    }

    /// Cross-site variant of [`start_fast_with_handoff_crash_gate`] with an
    /// independently selected node identity.
    #[cfg(all(unix, feature = "handoff-test-support"))]
    pub async fn start_fast_with_node_key_and_handoff_crash_gate<S>(
        node_key: Ed25519SigningKey,
        plant: S,
        boundary: ryeos_app::worker_handoff::test_support::HandoffCrashBoundary,
    ) -> anyhow::Result<(Self, fast_fixture::FastFixture, HandoffCrashGate)>
    where
        S: FnOnce(&Path, &Path, &fast_fixture::FastFixture) -> anyhow::Result<()>,
    {
        let (gate, writer) = HandoffCrashGate::pair(boundary)?;
        let (harness, fixture) = Self::start_fast_with_node_key(node_key, plant, move |command| {
            HandoffCrashGate::attach_writer(command, writer, boundary)
                .expect("bind handoff crash gate to daemon");
        })
        .await?;
        Ok((harness, fixture, gate))
    }

    /// Re-spawn a stopped fast-fixture daemon with one test-only handoff crash
    /// gate. Unlike the startup-recovery helper below, this waits for normal
    /// readiness and returns the parent gate so a test can issue a live request,
    /// observe its exact durable cut, and SIGKILL the process.
    #[cfg(all(unix, feature = "handoff-test-support"))]
    pub async fn respawn_with_handoff_crash_gate(
        &mut self,
        boundary: ryeos_app::worker_handoff::test_support::HandoffCrashBoundary,
        tweak: impl FnOnce(&mut Command),
    ) -> anyhow::Result<HandoffCrashGate> {
        self.stop_live_daemon_before_respawn().await?;
        let bind_before = self.bind;
        let bind = self.respawn_bind();
        let harness_id = next_harness_id();
        let stderr_log_path = daemon_stderr_log_path(self._state_dir_outer.path(), harness_id);
        let daemon_json = self.state_path.join("daemon.json");
        let _ = std::fs::remove_file(&daemon_json);
        let (gate, writer) = HandoffCrashGate::pair(boundary)?;
        let mut cmd = self.respawn_command(bind)?;
        cmd.stdout(Stdio::null())
            .stderr(daemon_stderr_stdio(&stderr_log_path)?)
            .kill_on_drop(true);
        HandoffCrashGate::attach_writer(&mut cmd, writer, boundary)?;
        tweak(&mut cmd);

        let startup_deadline = daemon_startup_deadline()?;
        self.child = cmd.spawn()?;
        wait_for_daemon_discovery(
            &mut self.child,
            &daemon_json,
            &stderr_log_path,
            "gated respawned daemon",
            startup_deadline,
        )
        .await?;
        self.bind = read_actual_bind(&daemon_json)?;
        Self::note_moved_endpoint(bind_before, self.bind);
        wait_for_daemon_ready(
            &mut self.child,
            self.bind,
            &stderr_log_path,
            "gated respawned daemon",
            startup_deadline,
        )
        .await?;
        self.stderr_log_path = stderr_log_path;
        Ok(gate)
    }

    /// Re-spawn against the same durable app root and return only after normal
    /// startup recovery reaches one exact handoff boundary.
    ///
    /// Unlike [`respawn_with`], this deliberately does not wait for daemon
    /// readiness: recovery can reach the cut before the ready surface is
    /// published. On success the child is still alive and parked at the cut;
    /// callers must [`kill_daemon`] it before a normal respawn.
    #[cfg(all(unix, feature = "handoff-test-support"))]
    pub async fn respawn_until_handoff_crash_boundary(
        &mut self,
        boundary: ryeos_app::worker_handoff::test_support::HandoffCrashBoundary,
    ) -> anyhow::Result<ryeos_app::worker_handoff::test_support::HandoffPhaseCutEvidence> {
        self.stop_live_daemon_before_respawn().await?;
        let bind = self.respawn_bind();
        let harness_id = next_harness_id();
        let stderr_log_path = daemon_stderr_log_path(self._state_dir_outer.path(), harness_id);
        let daemon_json = self.state_path.join("daemon.json");
        let _ = std::fs::remove_file(&daemon_json);
        let (mut gate, writer) = HandoffCrashGate::pair(boundary)?;

        let mut command = self.respawn_command(bind)?;
        command
            .stdout(Stdio::null())
            .stderr(daemon_stderr_stdio(&stderr_log_path)?)
            .kill_on_drop(true);
        HandoffCrashGate::attach_writer(&mut command, writer, boundary)?;

        self.child = command.spawn()?;
        self.stderr_log_path = stderr_log_path.clone();
        match gate.wait_reached().await {
            Ok(evidence) => Ok(evidence),
            Err(error) => {
                let stderr =
                    stop_and_collect_daemon_stderr(&mut self.child, &stderr_log_path).await;
                Err(error).with_context(|| {
                    format!(
                        "respawned daemon did not reach handoff boundary `{boundary}`; daemon stderr:\n{stderr}"
                    )
                })
            }
        }
    }
}
