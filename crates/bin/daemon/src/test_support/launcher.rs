//! An optional program the harness runs the daemon under.
//!
//! A test that needs the daemon traced or confined sets
//! `RYEOSD_TEST_LAUNCH_PREFIX` in its own process to the program and its
//! arguments joined by the ASCII unit separator (`\x1f`); every daemon the
//! harness starts then runs as that program's last argument. Unset, the daemon
//! is started directly.

use std::path::PathBuf;

use tokio::process::Command;

/// The variable naming the launch prefix.
pub const PREFIX_VARIABLE: &str = "RYEOSD_TEST_LAUNCH_PREFIX";

/// The separator between the prefix program and its arguments.
pub const SEPARATOR: char = '\x1f';

/// A command that starts `binary`, under the launch prefix when one is set.
pub fn command(binary: PathBuf) -> Command {
    let prefix = std::env::var(PREFIX_VARIABLE).unwrap_or_default();
    let mut parts = prefix.split(SEPARATOR).filter(|part| !part.is_empty());
    match parts.next() {
        Some(program) => {
            let mut command = Command::new(program);
            command.args(parts).arg(binary);
            command
        }
        None => Command::new(binary),
    }
}
