//! A loopback port a test daemon keeps for the life of its harness.
//!
//! A respawned daemon re-binds the port its first incarnation had, so a
//! cross-node peer that recorded the endpoint keeps reaching it. A port the
//! kernel chose for `bind(:0)` lies in the ephemeral range, which every
//! outbound connection and every other `bind(:0)` on the host also draws
//! from: between a stop and a respawn anything could take it. A claimed port
//! therefore comes from a band below the ephemeral range, which the kernel
//! never hands out, and an exclusive per-port lock keeps two harnesses, in
//! any test process on the host, from claiming the same one.
//!
//! The band is `[low / 2, low - 1]` for the kernel's ephemeral low end `low`,
//! and must start at or above twice the compiled default node port. A band
//! that would start lower is refused, so it never meets the default bind or
//! the ports just above it. Residual: an operator may bind a node explicitly
//! to a port inside the band on the same host. Tests run on CI runners,
//! where no such node runs.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

/// How many ports of the band one claim tries before it gives up.
const CLAIM_ATTEMPTS: usize = 512;

/// Why no band or no port could be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestPortRefusal {
    /// The band below the ephemeral range would start under twice the
    /// compiled default node port, or under the first unprivileged port.
    BandTooLow {
        ephemeral_low: u16,
        band_low: u16,
        floor: u16,
    },
    /// Every port tried in the band was locked by another harness or held by
    /// another process.
    BandExhausted {
        band: RangeInclusive<u16>,
        attempts: usize,
    },
}

impl std::fmt::Display for TestPortRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BandTooLow {
                ephemeral_low,
                band_low,
                floor,
            } => write!(
                f,
                "test port band would start at {band_low} (below the ephemeral low end \
                 {ephemeral_low}), under the floor {floor}"
            ),
            Self::BandExhausted { band, attempts } => write!(
                f,
                "no free test port in the band {}-{} after {attempts} attempts",
                band.start(),
                band.end()
            ),
        }
    }
}

impl std::error::Error for TestPortRefusal {}

/// The band a test port is claimed from, for the kernel's ephemeral low end.
pub fn test_port_band(ephemeral_low: u16) -> Result<RangeInclusive<u16>, TestPortRefusal> {
    let default_port = ryeos_node_runtime::config::COMPILED_DEFAULT_BIND.port();
    let floor = default_port.saturating_mul(2).max(1024);
    let band_low = ephemeral_low / 2;
    if band_low < floor || ephemeral_low == 0 {
        return Err(TestPortRefusal::BandTooLow {
            ephemeral_low,
            band_low,
            floor,
        });
    }
    Ok(band_low..=ephemeral_low - 1)
}

/// A loopback port this harness holds until it is dropped.
pub struct TestPortClaim {
    port: u16,
    _lock: lillux::ExactExclusiveFileLock,
}

impl std::fmt::Debug for TestPortClaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestPortClaim")
            .field("port", &self.port)
            .finish()
    }
}

impl TestPortClaim {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn bind(&self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.port))
    }
}

/// The shared directory of per-port lock files, mode 0700.
pub fn test_port_lock_dir() -> anyhow::Result<PathBuf> {
    let dir = std::env::temp_dir().join("ryeos-test-ports");
    lillux::atomic_fs::create_dir_exact_mode(&dir, 0o700)?;
    Ok(dir)
}

/// Claim a port from the band for the life of the returned value.
pub fn claim_test_port() -> anyhow::Result<TestPortClaim> {
    let (ephemeral_low, _) = lillux::local_ports::ephemeral_port_range()?;
    let band = test_port_band(ephemeral_low)?;
    claim_test_port_in(&test_port_lock_dir()?, band)
}

/// Claim a port from `band`, with its lock file in `lock_dir`. The lock is
/// taken first, so two harnesses never probe the same port at once; then a
/// bind probe skips a port some other process holds.
pub fn claim_test_port_in(
    lock_dir: &Path,
    band: RangeInclusive<u16>,
) -> anyhow::Result<TestPortClaim> {
    let width = usize::from(band.end() - band.start()) + 1;
    let start = usize::from(std::process::id() as u16) % width;
    let attempts = width.min(CLAIM_ATTEMPTS);
    for step in 0..attempts {
        let port = band.start() + ((start + step) % width) as u16;
        if let Some(claim) = try_claim_test_port(lock_dir, port)? {
            return Ok(claim);
        }
    }
    Err(TestPortRefusal::BandExhausted { band, attempts }.into())
}

/// Claim exactly `port`, or `None` when another harness holds its lock or
/// another process holds the port.
pub fn try_claim_test_port(lock_dir: &Path, port: u16) -> anyhow::Result<Option<TestPortClaim>> {
    let lock = match lillux::ExactExclusiveFileLock::acquire(&lock_dir.join(format!("{port}.lock")))
    {
        Ok(lock) => lock,
        Err(error) if error.downcast_ref::<lillux::ExactLockHeld>().is_some() => return Ok(None),
        Err(error) => return Err(error),
    };
    let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    match TcpListener::bind(address) {
        Ok(probe) => drop(probe),
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    Ok(Some(TestPortClaim { port, _lock: lock }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_band_that_would_reach_the_default_node_port_is_refused() {
        // Band 6000-11999 contains the default port.
        assert!(matches!(
            test_port_band(12000),
            Err(TestPortRefusal::BandTooLow { .. })
        ));
        // Band 7450-14899 misses the default port but starts under twice it.
        assert!(matches!(
            test_port_band(14900),
            Err(TestPortRefusal::BandTooLow { .. })
        ));
        assert_eq!(test_port_band(32768).unwrap(), 16384..=32767);
    }

    #[test]
    fn a_claimed_port_is_never_claimed_again_while_held_and_is_free_after() {
        let dir = tempfile::tempdir().unwrap();
        let band = test_port_band(32768).unwrap();
        let first = claim_test_port_in(dir.path(), band.clone()).unwrap();
        assert!(
            try_claim_test_port(dir.path(), first.port())
                .unwrap()
                .is_none()
        );
        let second = claim_test_port_in(dir.path(), band).unwrap();
        assert_ne!(first.port(), second.port());
        let port = first.port();
        drop(first);
        assert!(try_claim_test_port(dir.path(), port).unwrap().is_some());
    }

    #[test]
    fn a_port_another_process_holds_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let outside = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = outside.local_addr().unwrap().port();
        assert!(try_claim_test_port(dir.path(), port).unwrap().is_none());
    }

    #[test]
    fn kernel_chosen_ports_never_land_in_the_band() {
        let (low, _) = lillux::local_ports::ephemeral_port_range().unwrap();
        let band = test_port_band(low).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let claim = claim_test_port_in(dir.path(), band.clone()).unwrap();
        // Churn the kernel's allocator: listeners and outbound connections.
        let mut held = Vec::new();
        for _ in 0..64 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let outbound = std::net::TcpStream::connect(address).unwrap();
            for port in [address.port(), outbound.local_addr().unwrap().port()] {
                assert!(
                    !band.contains(&port),
                    "the kernel handed out {port} from the band"
                );
            }
            held.push((listener, outbound));
        }
        // The claimed port is still free to bind after the churn.
        drop(TcpListener::bind(claim.bind()).unwrap());
    }

    const CHILD_DIR: &str = "RYEOS_TEST_PORT_CHILD_DIR";

    /// Run only as the child of the cross-process test below: claim a port in
    /// the shared directory, report it, then exit without dropping the claim,
    /// as a crashed harness would.
    #[test]
    fn port_claim_child_process() {
        let Some(dir) = std::env::var_os(CHILD_DIR).map(PathBuf::from) else {
            return;
        };
        let claim = claim_test_port_in(&dir, test_port_band(32768).unwrap()).unwrap();
        std::fs::write(dir.join("child-port.tmp"), claim.port().to_string()).unwrap();
        std::fs::rename(dir.join("child-port.tmp"), dir.join("child-port")).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !dir.join("release").exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::process::exit(0);
    }

    #[test]
    fn separate_processes_never_share_a_port_and_a_dead_holders_port_is_reusable() {
        let dir = tempfile::tempdir().unwrap();
        let name = format!(
            "{}::port_claim_child_process",
            module_path!()
                .split_once("::")
                .map_or(module_path!(), |(_, path)| path)
        );
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--test-threads=1", "--nocapture"])
            .env(CHILD_DIR, dir.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let report = dir.path().join("child-port");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !report.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the child never reported its port"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let child_port: u16 = std::fs::read_to_string(&report).unwrap().parse().unwrap();

        assert!(
            try_claim_test_port(dir.path(), child_port)
                .unwrap()
                .is_none()
        );
        let mine = claim_test_port_in(dir.path(), test_port_band(32768).unwrap()).unwrap();
        assert_ne!(mine.port(), child_port);

        std::fs::write(dir.path().join("release"), b"").unwrap();
        assert!(child.wait().unwrap().success());
        assert!(
            try_claim_test_port(dir.path(), child_port)
                .unwrap()
                .is_some(),
            "a port whose holder exited without releasing it must be claimable"
        );
    }
}
